import { describe, expect, it, vi } from 'vitest';

import { createWorkerVerifyApi, type WorkerLike } from './verify-adapter';
import {
  extractTransferableBuffers,
  type VerifyWorkerRequest,
  type VerifyWorkerResponse,
} from './verify-protocol';
import { createVerifyWorkerHandler } from './verify-worker';

function createFakeWorker(): {
  worker: WorkerLike;
  posted: VerifyWorkerRequest[];
  postCalls: Array<{ args: unknown[]; message: VerifyWorkerRequest; transfer?: Transferable[] }>;
  isTerminated: () => boolean;
  emitMessage: (data: VerifyWorkerResponse) => void;
  emitError: (message: string) => void;
  emitMessageError: () => void;
} {
  const posted: VerifyWorkerRequest[] = [];
  const postCalls: Array<{
    args: unknown[];
    message: VerifyWorkerRequest;
    transfer?: Transferable[];
  }> = [];
  let terminated = false;
  const messageListeners = new Set<(event: MessageEvent<VerifyWorkerResponse>) => void>();
  const errorListeners = new Set<(event: ErrorEvent) => void>();
  const messageErrorListeners = new Set<(event: MessageEvent) => void>();

  const worker: WorkerLike = {
    postMessage(...args: [VerifyWorkerRequest, Transferable?]) {
      const [message, transfer] = args as [VerifyWorkerRequest, Transferable[] | undefined];
      posted.push(message);
      postCalls.push({ args, message, transfer });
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
    emitMessageError() {
      const event = {} as MessageEvent;
      for (const listener of [...messageErrorListeners]) {
        listener(event);
      }
    },
  };
}

describe('verify-worker protocol', () => {
  it('correlates multiple in-flight requests by numeric ID even when responses arrive out of order', async () => {
    const fake = createFakeWorker();
    const apiPromise = createWorkerVerifyApi(fake.worker);
    expect(fake.posted).toEqual([{ type: 'init' }]);

    fake.emitMessage({ type: 'ready' });
    const api = await apiPromise;

    const firstPromise = api.verifyAttestation('{"id":"first"}', '["k1"]');
    const secondPromise = api.verifyAttestation('{"id":"second"}', '["k2"]');

    expect(fake.posted[1]).toEqual({
      type: 'verify',
      id: 1,
      attestationJson: '{"id":"first"}',
      trustRootJson: '["k1"]',
    });
    expect(fake.posted[2]).toEqual({
      type: 'verify',
      id: 2,
      attestationJson: '{"id":"second"}',
      trustRootJson: '["k2"]',
    });

    // Reply out of order: ID 2 arrives before ID 1
    fake.emitMessage({
      type: 'result',
      id: 2,
      report: {
        ok: false,
        sha256: true,
        signature: false,
        inclusion: true,
        quorum: true,
        error: 'bad signature on second',
      },
    });
    fake.emitMessage({
      type: 'result',
      id: 1,
      report: {
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      },
    });

    await expect(secondPromise).resolves.toEqual({
      ok: false,
      sha256: true,
      signature: false,
      inclusion: true,
      quorum: true,
      error: 'bad signature on second',
    });
    await expect(firstPromise).resolves.toEqual({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    });
  });

  it('delivers structured AttestationReport for malformed inputs without throwing', async () => {
    const responses: VerifyWorkerResponse[] = [];
    const handler = createVerifyWorkerHandler({
      initWasm: async () => undefined,
      verifyAttestation: () =>
        JSON.stringify({
          ok: false,
          sha256: false,
          signature: false,
          inclusion: false,
          quorum: false,
          error: 'invalid attestation JSON',
        }),
      postMessage: (msg) => responses.push(msg),
    });

    await handler({ type: 'init' });
    await handler({
      type: 'verify',
      id: 7,
      attestationJson: 'not valid json',
      trustRootJson: '[]',
    });

    expect(responses).toEqual([
      { type: 'ready' },
      {
        type: 'result',
        id: 7,
        report: {
          ok: false,
          sha256: false,
          signature: false,
          inclusion: false,
          quorum: false,
          error: 'invalid attestation JSON',
        },
      },
    ]);
  });

  it('propagates init errors, per-request worker errors, and fatal worker crashes', async () => {
    // 1. Worker handler init failure and verify-before-init error
    const handlerResponses: VerifyWorkerResponse[] = [];
    const failingHandler = createVerifyWorkerHandler({
      initWasm: async () => {
        throw new Error('wasm compile failed');
      },
      verifyAttestation: () => {
        throw new Error('should not run');
      },
      postMessage: (msg) => handlerResponses.push(msg),
    });

    await failingHandler({
      type: 'verify',
      id: 1,
      attestationJson: '{}',
      trustRootJson: '[]',
    });
    await failingHandler({ type: 'init' });

    expect(handlerResponses).toEqual([
      {
        type: 'error',
        id: 1,
        message: 'O verificador WASM ainda não foi inicializado no worker.',
      },
      {
        type: 'init-error',
        message: 'wasm compile failed',
      },
    ]);

    // 2. Worker handler unexpected throw during verify_attestation
    const runtimeErrorResponses: VerifyWorkerResponse[] = [];
    const runtimeHandler = createVerifyWorkerHandler({
      initWasm: async () => undefined,
      verifyAttestation: () => {
        throw new Error('wasm unreachable trap');
      },
      postMessage: (msg) => runtimeErrorResponses.push(msg),
    });

    await runtimeHandler({ type: 'init' });
    // Second init is idempotent
    await runtimeHandler({ type: 'init' });
    await runtimeHandler({
      type: 'verify',
      id: 3,
      attestationJson: '{}',
      trustRootJson: '[]',
    });

    expect(runtimeErrorResponses).toEqual([
      { type: 'ready' },
      { type: 'ready' },
      { type: 'error', id: 3, message: 'wasm unreachable trap' },
    ]);

    // 3. Adapter per-request error & fatal worker error event
    const fake = createFakeWorker();
    const onDispose = vi.fn();
    const apiPromise = createWorkerVerifyApi(fake.worker, onDispose);
    fake.emitMessage({ type: 'ready' });
    const api = await apiPromise;

    const req1 = api.verifyAttestation('{}', '[]');
    fake.emitMessage({ type: 'error', id: 1, message: 'corrupted report json' });
    await expect(req1).rejects.toThrow('corrupted report json');

    const req2 = api.verifyAttestation('{}', '[]');
    fake.emitError('worker script crashed');
    await expect(req2).rejects.toThrow('worker script crashed');
    expect(fake.isTerminated()).toBe(true);
    expect(onDispose).toHaveBeenCalledTimes(1);

    // Subsequent calls after crash reject immediately
    await expect(api.verifyAttestation('{}', '[]')).rejects.toThrow(/encerrado/i);
  });

  it('terminates the worker, rejects in-flight requests, and rejects future calls on dispose()', async () => {
    const fake = createFakeWorker();
    const onDispose = vi.fn();
    const apiPromise = createWorkerVerifyApi(fake.worker, onDispose);
    fake.emitMessage({ type: 'ready' });
    const api = await apiPromise;

    const inFlight = api.verifyAttestation('{}', '[]');
    api.dispose();
    // Second dispose is idempotent
    api.dispose();

    expect(fake.isTerminated()).toBe(true);
    expect(onDispose).toHaveBeenCalledTimes(1);
    await expect(inFlight).rejects.toThrow(/encerrado/i);
    await expect(api.verifyAttestation('{}', '[]')).rejects.toThrow(/encerrado/i);
  });

  it('handles messageerror events by rejecting pending work and terminating the worker', async () => {
    const fake = createFakeWorker();
    const apiPromise = createWorkerVerifyApi(fake.worker);
    fake.emitMessage({ type: 'ready' });
    const api = await apiPromise;

    const inFlight = api.verifyAttestation('{}', '[]');
    fake.emitMessageError();

    await expect(inFlight).rejects.toThrow(/desserializar/i);
    expect(fake.isTerminated()).toBe(true);
  });

  it('routes verify-ovb and tamper-ovb messages through the worker handler and adapter', async () => {
    const responses: VerifyWorkerResponse[] = [];
    const rawRustOvbJson = {
      ok: true,
      passed_phases: 10,
      total_phases: 10,
      passed_checks: 44,
      total_checks: 44,
      metadata: {
        bundle_id: 'ab'.repeat(32),
        format_version: 1,
        algorithm: 'ML-DSA-65 (FIPS 204)',
        archive_bytes: 49152,
        receipt_count: 12,
        mmr_root: 'cd'.repeat(32),
        computed_mmr_root: 'cd'.repeat(32),
        policy_digest: 'ef'.repeat(32),
        wasm_digest: '12'.repeat(32),
      },
      phases: [],
      receipts: [],
      error: null,
    };

    const parsedOvbReport = {
      ok: true,
      verdictKind: 'verified',
      passedPhases: 10,
      totalPhases: 10,
      passedChecks: 44,
      totalChecks: 44,
      metadata: {
        bundleId: 'ab'.repeat(32),
        formatVersion: 1,
        algorithm: 'ML-DSA-65 (FIPS 204)',
        archiveBytes: 49152,
        receiptCount: 12,
        mmrRoot: 'cd'.repeat(32),
        computedMmrRoot: 'cd'.repeat(32),
        policyDigest: 'ef'.repeat(32),
        wasmDigest: '12'.repeat(32),
      },
      phases: [],
      receipts: [],
      error: null,
    };

    const receivedOvbArgs: Array<{ bytes: Uint8Array; trustRootJson: string | undefined }> = [];
    const handler = createVerifyWorkerHandler({
      initWasm: async () => undefined,
      verifyAttestation: () => '{}',
      verifyOvbBundleWithTrustRoot: (bytes, trustRootJson) => {
        receivedOvbArgs.push({ bytes, trustRootJson });
        return JSON.stringify(rawRustOvbJson);
      },
      tamperOvbReceiptByte: (bytes, index) => {
        const copy = new Uint8Array(bytes);
        if (copy.length > 0) {
          copy[0] ^= index & 0xff;
        }
        return copy;
      },
      postMessage: (msg) => responses.push(msg),
    });

    const sampleTrustRoot = '["aa"]';
    await handler({ type: 'init' });
    await handler({
      type: 'verify-ovb',
      id: 10,
      bundleBytes: new Uint8Array([1, 2, 3]),
      trustRootJson: sampleTrustRoot,
    });
    await handler({
      type: 'tamper-ovb',
      id: 11,
      bundleBytes: new Uint8Array([0x10, 0x20]),
      receiptIndex: 4,
    });

    expect(receivedOvbArgs).toEqual([
      { bytes: new Uint8Array([1, 2, 3]), trustRootJson: sampleTrustRoot },
    ]);
    expect(responses[0]).toEqual({ type: 'ready' });
    expect(responses[1]).toEqual({
      type: 'ovb-result',
      id: 10,
      report: parsedOvbReport,
    });
    expect(responses[2]).toEqual({
      type: 'tamper-result',
      id: 11,
      bundleBytes: new Uint8Array([0x14, 0x20]),
    });

    const fake = createFakeWorker();
    const apiPromise = createWorkerVerifyApi(fake.worker);
    fake.emitMessage({ type: 'ready' });
    const api = await apiPromise;

    const verifyPromise = api.verifyOvbBundle(new Uint8Array([9, 8, 7]), sampleTrustRoot);
    const tamperPromise = api.tamperOvbReceiptByte(new Uint8Array([9, 8, 7]), 4);

    expect(fake.posted[1]).toEqual({
      type: 'verify-ovb',
      id: 1,
      bundleBytes: new Uint8Array([9, 8, 7]),
      trustRootJson: sampleTrustRoot,
    });
    expect(fake.posted[2]).toEqual({
      type: 'tamper-ovb',
      id: 2,
      bundleBytes: new Uint8Array([9, 8, 7]),
      receiptIndex: 4,
    });

    fake.emitMessage({
      type: 'ovb-result',
      id: 1,
      report: parsedOvbReport as unknown as import('./verify-protocol').OvbVerificationReport,
    });
    fake.emitMessage({
      type: 'tamper-result',
      id: 2,
      bundleBytes: new Uint8Array([1, 8, 7]),
    });

    await expect(verifyPromise).resolves.toMatchObject({
      ok: true,
      verdictKind: 'verified',
      passedPhases: 10,
      passedChecks: 44,
    });
    await expect(tamperPromise).resolves.toEqual(new Uint8Array([1, 8, 7]));
  });

  it('parses explicit verdict_kind and safely derives fallback verdictKind when omitted', async () => {
    const { parseOvbReport } = await import('./verify-protocol');

    const explicitPolicy = parseOvbReport(
      JSON.stringify({
        ok: false,
        verdict_kind: 'policy_violation',
        passed_phases: 8,
        total_phases: 10,
        passed_checks: 40,
        total_checks: 44,
        phases: [],
        metadata: {},
        receipts: [],
        error: 'policy failed',
      }),
    );
    expect(explicitPolicy.verdictKind).toBe('policy_violation');

    const legacyInvalidFormat = parseOvbReport(
      JSON.stringify({
        ok: false,
        passed_phases: 0,
        total_phases: 10,
        passed_checks: 0,
        total_checks: 44,
        phases: [
          { number: 1, key: 'zip_parse', label: '1. Parse ZIP', ok: false, checks: [] },
          { number: 5, key: 'file_integrity', label: '5. Integridade', ok: false, checks: [] },
        ],
        metadata: {},
        receipts: [],
        error: 'invalid zip',
      }),
    );
    expect(legacyInvalidFormat.verdictKind).toBe('invalid_format');

    const legacyPolicy = parseOvbReport(
      JSON.stringify({
        ok: false,
        passed_phases: 8,
        total_phases: 10,
        passed_checks: 40,
        total_checks: 44,
        phases: [
          { number: 1, key: 'zip_parse', label: '1', ok: true, checks: [] },
          { number: 2, key: 'manifest_cbor', label: '2', ok: true, checks: [] },
          { number: 7, key: 'execution_policy', label: '7', ok: false, checks: [] },
          { number: 10, key: 'final_verdict', label: '10', ok: false, checks: [] },
        ],
        metadata: {},
        receipts: [],
        error: 'policy mismatch',
      }),
    );
    expect(legacyPolicy.verdictKind).toBe('policy_violation');

    const legacyTamper = parseOvbReport(
      JSON.stringify({
        ok: false,
        passed_phases: 6,
        total_phases: 10,
        passed_checks: 35,
        total_checks: 44,
        phases: [
          { number: 1, key: 'zip_parse', label: '1', ok: true, checks: [] },
          { number: 5, key: 'file_integrity', label: '5', ok: false, checks: [] },
          { number: 8, key: 'afir_receipts', label: '8', ok: false, checks: [] },
        ],
        metadata: {},
        receipts: [],
        error: 'digest mismatch',
      }),
    );
    expect(legacyTamper.verdictKind).toBe('integrity_violation');

    const explicitUntrusted = parseOvbReport(
      JSON.stringify({
        ok: false,
        verdict_kind: 'untrusted_signer',
        passed_phases: 8,
        total_phases: 10,
        passed_checks: 42,
        total_checks: 45,
        phases: [],
        metadata: {},
        receipts: [],
        error: 'signatário não confiável',
      }),
    );
    expect(explicitUntrusted.verdictKind).toBe('untrusted_signer');

    const legacyUntrusted = parseOvbReport(
      JSON.stringify({
        ok: false,
        passed_phases: 8,
        total_phases: 10,
        passed_checks: 42,
        total_checks: 45,
        phases: [
          { number: 1, key: 'zip_parse', label: '1', ok: true, checks: [] },
          {
            number: 3,
            key: 'mldsa65_signature',
            label: '3',
            ok: false,
            checks: [
              { id: '3.5', label: 'ML-DSA-65', ok: true, detail: null },
              { id: '3.6', label: 'Trust root', ok: false, detail: 'missing trust root' },
            ],
          },
          { number: 10, key: 'final_verdict', label: '10', ok: false, checks: [] },
        ],
        metadata: {},
        receipts: [],
        error: 'missing trust root',
      }),
    );
    expect(legacyUntrusted.verdictKind).toBe('untrusted_signer');
  });

  it('forwards trustRootJson through worker adapter and dispatches to verifyOvbBundleWithTrustRoot', async () => {
    const fake = createFakeWorker();
    const apiPromise = createWorkerVerifyApi(fake.worker);
    fake.emitMessage({ type: 'ready' });
    const api = await apiPromise;

    const bytes = new Uint8Array([1, 2, 3]);
    const trustRoot = '["aabbcc"]';
    const verifyPromise = api.verifyOvbBundle(bytes, trustRoot);

    expect(fake.posted[1]).toEqual({
      type: 'verify-ovb',
      id: 1,
      bundleBytes: bytes,
      trustRootJson: trustRoot,
    });

    fake.emitMessage({
      type: 'ovb-result',
      id: 1,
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
          bundleId: 'b1',
          algorithm: 'ML-DSA-65 / BLAKE3',
          mmrRoot: 'm1',
          computedMmrRoot: 'm1',
          wasmDigest: 'w1',
          policyDigest: 'p1',
          receiptCount: 2,
          archiveBytes: 3,
        },
        receipts: [],
        error: null,
      },
    });
    await expect(verifyPromise).resolves.toMatchObject({ ok: true, verdictKind: 'verified' });

    const verifyWithTrustRoot = vi.fn((_bundleBytes: Uint8Array, trustRootJson: string) =>
      trustRootJson.length > 0
        ? JSON.stringify({
            ok: true,
            verdict_kind: 'verified',
            passed_phases: 10,
            total_phases: 10,
            passed_checks: 45,
            total_checks: 45,
            phases: [],
            metadata: {},
            receipts: [],
            error: null,
          })
        : JSON.stringify({
            ok: false,
            verdict_kind: 'untrusted_signer',
            passed_phases: 8,
            total_phases: 10,
            passed_checks: 42,
            total_checks: 45,
            phases: [],
            metadata: {},
            receipts: [],
            error: 'missing trust root',
          }),
    );

    const responses: VerifyWorkerResponse[] = [];
    const handler = createVerifyWorkerHandler({
      initWasm: async () => undefined,
      verifyAttestation: () => '{}',
      verifyOvbBundleWithTrustRoot: verifyWithTrustRoot,
      postMessage: (msg) => responses.push(msg),
    });

    await handler({ type: 'init' });
    await handler({ type: 'verify-ovb', id: 10, bundleBytes: bytes });
    await handler({ type: 'verify-ovb', id: 11, bundleBytes: bytes, trustRootJson: trustRoot });

    expect(verifyWithTrustRoot).toHaveBeenCalledTimes(2);
    expect(verifyWithTrustRoot).toHaveBeenNthCalledWith(1, bytes, '');
    expect(verifyWithTrustRoot).toHaveBeenNthCalledWith(2, bytes, trustRoot);
    expect(responses[1]).toMatchObject({
      type: 'ovb-result',
      id: 10,
      report: { ok: false, verdictKind: 'untrusted_signer' },
    });
    expect(responses[2]).toMatchObject({
      type: 'ovb-result',
      id: 11,
      report: { ok: true, verdictKind: 'verified' },
    });
  });

  it('forwards locale through worker adapter and dispatches to verifyOvbBundleWithLocale', async () => {
    const fake = createFakeWorker();
    const apiPromise = createWorkerVerifyApi(fake.worker);
    fake.emitMessage({ type: 'ready' });
    const api = await apiPromise;

    const bytes = new Uint8Array([4, 5, 6]);
    const trustRoot = '["aabbcc"]';
    const verifyPromise = api.verifyOvbBundle(bytes, trustRoot, { locale: 'en-US' });

    expect(fake.posted[1]).toEqual({
      type: 'verify-ovb',
      id: 1,
      bundleBytes: bytes,
      trustRootJson: trustRoot,
      locale: 'en-US',
    });

    fake.emitMessage({
      type: 'ovb-result',
      id: 1,
      report: {
        ok: true,
        verdictKind: 'verified',
        locale: 'en-US',
        passedPhases: 10,
        totalPhases: 10,
        passedChecks: 45,
        totalChecks: 45,
        phases: [],
        metadata: {
          formatVersion: 2,
          bundleId: 'b1',
          algorithm: 'ML-DSA-65 / BLAKE3',
          mmrRoot: 'm1',
          computedMmrRoot: 'm1',
          wasmDigest: 'w1',
          policyDigest: 'p1',
          receiptCount: 2,
          archiveBytes: 3,
        },
        receipts: [],
        error: null,
      },
    });
    await expect(verifyPromise).resolves.toMatchObject({
      ok: true,
      verdictKind: 'verified',
      locale: 'en-US',
    });

    const verifyWithLocale = vi.fn((_b: Uint8Array, _tr: string, loc: string) =>
      JSON.stringify({
        ok: true,
        verdict_kind: 'verified',
        locale: loc,
        passed_phases: 10,
        total_phases: 10,
        passed_checks: 45,
        total_checks: 45,
        phases: [],
        metadata: {},
        receipts: [],
        error: null,
      }),
    );

    const responses: VerifyWorkerResponse[] = [];
    const handler = createVerifyWorkerHandler({
      initWasm: async () => undefined,
      verifyAttestation: () => '{}',
      verifyOvbBundleWithLocale: verifyWithLocale,
      postMessage: (msg) => responses.push(msg),
    });

    await handler({ type: 'init' });
    await handler({
      type: 'verify-ovb',
      id: 21,
      bundleBytes: bytes,
      trustRootJson: trustRoot,
      locale: 'pt-PT',
    });

    expect(verifyWithLocale).toHaveBeenCalledWith(bytes, trustRoot, 'pt-PT');
    expect(responses[1]).toMatchObject({
      type: 'ovb-result',
      id: 21,
      report: { ok: true, verdictKind: 'verified', locale: 'pt-PT' },
    });
  });

  it('extractTransferableBuffers returns [buffer] only for standalone non-empty ArrayBuffer views', () => {
    const standalone = new Uint8Array([1, 2, 3, 4]);
    expect(extractTransferableBuffers(standalone)).toEqual([standalone.buffer]);

    const empty = new Uint8Array(0);
    expect(extractTransferableBuffers(empty)).toEqual([]);

    const parent = new Uint8Array([10, 20, 30, 40, 50]);
    const offsetSlice = parent.subarray(1);
    const lengthSlice = parent.subarray(0, 3);
    const middleSlice = parent.subarray(1, 4);
    expect(extractTransferableBuffers(offsetSlice)).toEqual([]);
    expect(extractTransferableBuffers(lengthSlice)).toEqual([]);
    expect(extractTransferableBuffers(middleSlice)).toEqual([]);

    if (typeof SharedArrayBuffer !== 'undefined') {
      const shared = new Uint8Array(new SharedArrayBuffer(8));
      expect(extractTransferableBuffers(shared)).toEqual([]);
    }
  });

  it('reads Blob inputs off-thread in verify-ovb/tamper-ovb and transfers non-empty tamper-result buffers zero-copy', async () => {
    const postedCalls: Array<{ message: VerifyWorkerResponse; transfer?: Transferable[] }> = [];
    const seenVerifyBytes: Uint8Array[] = [];
    const seenTamperBytes: Uint8Array[] = [];
    const expectedTampered = new Uint8Array([0xaa, 0xbb, 0xcc]);

    const handler = createVerifyWorkerHandler({
      initWasm: async () => undefined,
      verifyAttestation: () => '{}',
      verifyOvbBundleWithTrustRoot: (bytes) => {
        seenVerifyBytes.push(bytes);
        return JSON.stringify({
          ok: true,
          verdict_kind: 'verified',
          passed_phases: 10,
          total_phases: 10,
          passed_checks: 45,
          total_checks: 45,
          phases: [],
          metadata: {},
          receipts: [],
          error: null,
        });
      },
      tamperOvbReceiptByte: (bytes, receiptIndex) => {
        seenTamperBytes.push(bytes);
        if (receiptIndex === 99) {
          return new Uint8Array(0);
        }
        return expectedTampered;
      },
      postMessage: (message, transfer) => {
        postedCalls.push(transfer !== undefined ? { message, transfer } : { message });
      },
    });

    await handler({ type: 'init' });

    const blob = new Blob([new Uint8Array([10, 20, 30, 40])]);
    await handler({ type: 'verify-ovb', id: 1, bundleBytes: blob });
    expect(seenVerifyBytes).toEqual([new Uint8Array([10, 20, 30, 40])]);
    expect(postedCalls[1]?.transfer).toBeUndefined();

    // Non-empty tamper result transfers its ArrayBuffer zero-copy
    await handler({ type: 'tamper-ovb', id: 2, bundleBytes: blob, receiptIndex: 3 });
    expect(seenTamperBytes[0]).toEqual(new Uint8Array([10, 20, 30, 40]));
    expect(postedCalls[2]?.message).toEqual({
      type: 'tamper-result',
      id: 2,
      bundleBytes: expectedTampered,
    });
    expect(postedCalls[2]?.transfer).toEqual([expectedTampered.buffer]);

    // Empty tamper result (byteLength === 0) must NOT pass an empty transfer list
    await handler({ type: 'tamper-ovb', id: 3, bundleBytes: blob, receiptIndex: 99 });
    expect(postedCalls[3]?.message).toEqual({
      type: 'tamper-result',
      id: 3,
      bundleBytes: new Uint8Array(0),
    });
    expect('transfer' in (postedCalls[3] ?? {})).toBe(false);
  });

  it('reports per-request worker error when async Blob.arrayBuffer() fails', async () => {
    const responses: VerifyWorkerResponse[] = [];
    const handler = createVerifyWorkerHandler({
      initWasm: async () => undefined,
      verifyAttestation: () => '{}',
      verifyOvbBundleWithTrustRoot: () => '{}',
      postMessage: (msg) => responses.push(msg),
    });

    await handler({ type: 'init' });

    const brokenBlob = new Blob([new Uint8Array([1, 2])]);
    vi.spyOn(brokenBlob, 'arrayBuffer').mockRejectedValueOnce(new Error('disk read aborted'));

    await handler({ type: 'verify-ovb', id: 42, bundleBytes: brokenBlob });
    expect(responses[1]).toEqual({
      type: 'error',
      id: 42,
      message: 'disk read aborted',
    });
  });

  it('passes Blob directly to worker and survives retries with the same Blob after crash or timeout', async () => {
    const workers: ReturnType<typeof createFakeWorker>[] = [];
    const apiPromise = createWorkerVerifyApi(() => {
      const w = createFakeWorker();
      workers.push(w);
      return w.worker;
    });
    workers[0].emitMessage({ type: 'ready' });
    const api = await apiPromise;

    const bundleBlob = new Blob([new Uint8Array([0x50, 0x4b, 0x03, 0x04])]);

    // 1. Crash during first verify attempt
    const firstAttempt = api.verifyOvbBundle(bundleBlob);
    expect(workers[0].posted[1]).toMatchObject({
      type: 'verify-ovb',
      id: 1,
    });
    const firstReq = workers[0].posted[1];
    expect(firstReq?.type === 'verify-ovb' && firstReq.bundleBytes).toBe(bundleBlob);

    workers[0].emitError('worker OOM');
    await expect(firstAttempt).rejects.toThrow('worker OOM');

    // 2. Retry with the exact same Blob on the respawned worker succeeds
    workers[1].emitMessage({ type: 'ready' });
    const secondAttempt = api.verifyOvbBundle(bundleBlob);
    const secondReq = workers[1].posted.find((m) => m.type === 'verify-ovb');
    expect(secondReq?.type === 'verify-ovb' && secondReq.bundleBytes).toBe(bundleBlob);
    if (secondReq && secondReq.type === 'verify-ovb') {
      workers[1].emitMessage({
        type: 'ovb-result',
        id: secondReq.id,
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
            bundleId: 'b1',
            algorithm: 'ML-DSA-65 / BLAKE3',
            mmrRoot: 'm1',
            computedMmrRoot: 'm1',
            wasmDigest: null,
            policyDigest: null,
            receiptCount: 1,
            archiveBytes: 4,
          },
          receipts: [],
          error: null,
        },
      });
    }
    await expect(secondAttempt).resolves.toMatchObject({ ok: true, verdictKind: 'verified' });
    expect(bundleBlob.size).toBe(4);
    api.dispose();
  });

  it('transfers [tampered.buffer] on tamper-result and omits transfer list for empty or subview results', async () => {
    const postCalls: Array<{
      args: unknown[];
      message: VerifyWorkerResponse;
      transfer?: Transferable[];
    }> = [];
    const expectedTampered = new Uint8Array([0xaa, 0xbb, 0xcc]);
    const parentForSubview = new Uint8Array([1, 2, 3, 4]);
    const subviewTampered = parentForSubview.subarray(1, 3);

    let nextTampered: Uint8Array = expectedTampered;
    const handler = createVerifyWorkerHandler({
      initWasm: async () => undefined,
      verifyAttestation: () => '{}',
      tamperOvbReceiptByte: () => nextTampered,
      postMessage: (...args) => {
        const [message, transfer] = args;
        postCalls.push({ args, message, transfer });
      },
    });

    await handler({ type: 'init' });

    // Standalone freshly allocated buffer MUST transfer [tampered.buffer]
    await handler({
      type: 'tamper-ovb',
      id: 1,
      bundleBytes: new Uint8Array([1, 2, 3]),
      receiptIndex: 0,
    });
    expect(postCalls[1].args).toHaveLength(2);
    expect(postCalls[1].message).toEqual({
      type: 'tamper-result',
      id: 1,
      bundleBytes: expectedTampered,
    });
    expect(postCalls[1].transfer).toEqual([expectedTampered.buffer]);
    expect(postCalls[1].transfer?.[0]).toBe(expectedTampered.buffer);

    // Empty result (invalid input) MUST call postMessage with 1 argument
    nextTampered = new Uint8Array(0);
    await handler({
      type: 'tamper-ovb',
      id: 2,
      bundleBytes: new Uint8Array([1, 2, 3]),
      receiptIndex: 0,
    });
    expect(postCalls[2].args).toHaveLength(1);
    expect(postCalls[2].transfer).toBeUndefined();

    // Subview result MUST call postMessage with 1 argument so parent buffer is not detached
    nextTampered = subviewTampered;
    await handler({
      type: 'tamper-ovb',
      id: 3,
      bundleBytes: new Uint8Array([1, 2, 3]),
      receiptIndex: 0,
    });
    expect(postCalls[3].args).toHaveLength(1);
    expect(postCalls[3].transfer).toBeUndefined();
  });

  it('defaults to structured clone and supports opt-in transfer in createWorkerVerifyApi with subview safety', async () => {
    const fake = createFakeWorker();
    const apiPromise = createWorkerVerifyApi(fake.worker);
    fake.emitMessage({ type: 'ready' });
    const api = await apiPromise;

    // Default verifyOvbBundle and tamperOvbReceiptByte MUST NOT pass a transfer list
    const retainedBytes = new Uint8Array([1, 2, 3, 4]);
    const p1 = api.verifyOvbBundle(retainedBytes);
    expect(fake.postCalls[1].args).toHaveLength(1);
    expect(fake.postCalls[1].transfer).toBeUndefined();

    const p2 = api.tamperOvbReceiptByte(retainedBytes, 0);
    expect(fake.postCalls[2].args).toHaveLength(1);
    expect(fake.postCalls[2].transfer).toBeUndefined();

    // Opt-in transfer: true MUST pass [bytes.buffer] for standalone Uint8Array
    const transferableVerifyBytes = new Uint8Array([5, 6, 7, 8]);
    const p3 = api.verifyOvbBundle(transferableVerifyBytes, undefined, { transfer: true });
    expect(fake.postCalls[3].args).toHaveLength(2);
    expect(fake.postCalls[3].transfer).toEqual([transferableVerifyBytes.buffer]);
    expect(fake.postCalls[3].transfer?.[0]).toBe(transferableVerifyBytes.buffer);

    const transferableTamperBytes = new Uint8Array([9, 10, 11, 12]);
    const p4 = api.tamperOvbReceiptByte(transferableTamperBytes, 2, { transfer: true });
    expect(fake.postCalls[4].args).toHaveLength(2);
    expect(fake.postCalls[4].transfer).toEqual([transferableTamperBytes.buffer]);
    expect(fake.postCalls[4].transfer?.[0]).toBe(transferableTamperBytes.buffer);

    // Subview and empty Uint8Array with transfer: true MUST omit transfer list
    const subview = new Uint8Array([1, 2, 3, 4]).subarray(1, 3);
    const p5 = api.verifyOvbBundle(subview, undefined, { transfer: true });
    expect(fake.postCalls[5].args).toHaveLength(1);
    expect(fake.postCalls[5].transfer).toBeUndefined();

    const empty = new Uint8Array(0);
    const p6 = api.tamperOvbReceiptByte(empty, 0, { transfer: true });
    expect(fake.postCalls[6].args).toHaveLength(1);
    expect(fake.postCalls[6].transfer).toBeUndefined();

    api.dispose();
    await Promise.allSettled([p1, p2, p3, p4, p5, p6]);
  });
});
