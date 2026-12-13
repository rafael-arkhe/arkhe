import { describe, expect, it } from 'vitest';
import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import { formatOvbVerdict } from './ovb-verdict';
import type { VerifyWorkerRequest, VerifyWorkerResponse } from './verify-protocol';
import { createWorkerVerifyApi as createPoolWorkerVerifyApi } from './verify-worker-pool';
import {
  createWorkerVerifyApi as createSupervisedWorkerVerifyApi,
  type WorkerLike,
} from './verify-worker-supervisor';

function createFakeWorker() {
  const posted: VerifyWorkerRequest[] = [];
  let messageListener: ((ev: MessageEvent<VerifyWorkerResponse>) => void) | null = null;

  const worker: WorkerLike = {
    postMessage(message: unknown) {
      posted.push(message as VerifyWorkerRequest);
    },
    addEventListener(
      type: 'message' | 'error' | 'messageerror',
      listener:
        | ((event: MessageEvent<VerifyWorkerResponse>) => void)
        | ((event: ErrorEvent) => void),
    ) {
      if (type === 'message') {
        messageListener = listener as (ev: MessageEvent<VerifyWorkerResponse>) => void;
      }
    },
    removeEventListener(type: 'message' | 'error' | 'messageerror') {
      if (type === 'message') {
        messageListener = null;
      }
    },
    terminate() {
      // no-op for fake worker
    },
  };

  return {
    worker,
    posted,
    emit(data: VerifyWorkerResponse) {
      messageListener?.({ data } as MessageEvent<VerifyWorkerResponse>);
    },
  };
}

const SAMPLE_REPORT = {
  ok: true,
  verdictKind: 'verified' as const,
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
};

describe('OVB locale forwarding pipeline', () => {
  it('verify-worker-supervisor forwards locale from options object and legacy string arg', async () => {
    const fake = createFakeWorker();
    const apiPromise = createSupervisedWorkerVerifyApi(fake.worker);
    fake.emit({ type: 'ready' });
    const api = await apiPromise;

    const bytes = new Uint8Array([1, 2, 3]);
    const p1 = api.verifyOvbBundle(bytes, '["aa"]', { locale: 'en-US', timeoutMs: 5000 });
    expect(fake.posted[1]).toEqual({
      type: 'verify-ovb',
      id: 1,
      bundleBytes: bytes,
      trustRootJson: '["aa"]',
      locale: 'en-US',
    });
    fake.emit({ type: 'ovb-result', id: 1, report: SAMPLE_REPORT });
    await expect(p1).resolves.toMatchObject({ ok: true, locale: 'en-US' });

    const p2 = api.verifyOvbBundle(bytes, undefined, 'pt-PT');
    expect(fake.posted[2]).toEqual({
      type: 'verify-ovb',
      id: 2,
      bundleBytes: bytes,
      trustRootJson: undefined,
      locale: 'pt-PT',
    });
    fake.emit({ type: 'ovb-result', id: 2, report: { ...SAMPLE_REPORT, locale: 'pt-PT' } });
    await expect(p2).resolves.toMatchObject({ ok: true, locale: 'pt-PT' });
  });

  it('verify-worker-pool forwards locale from options object into verify-ovb worker message', async () => {
    const fake = createFakeWorker();
    const apiPromise = createPoolWorkerVerifyApi(fake.worker);
    fake.emit({ type: 'ready' });
    const api = await apiPromise;

    const bytes = new Uint8Array([7, 8, 9]);
    const p1 = api.verifyOvbBundle(bytes, '["bb"]', { locale: 'pt-PT' });
    expect(fake.posted[1]).toEqual({
      type: 'verify-ovb',
      id: 1,
      bundleBytes: bytes,
      trustRootJson: '["bb"]',
      locale: 'pt-PT',
    });
    fake.emit({ type: 'ovb-result', id: 1, report: { ...SAMPLE_REPORT, locale: 'pt-PT' } });
    await expect(p1).resolves.toMatchObject({ ok: true, locale: 'pt-PT' });
  });

  it('formatOvbVerdict returns distinct localized labels across en-US, pt-BR, and pt-PT', () => {
    for (const catalog of [EN, PT_BR, PT_PT]) {
      const labels = new Set([
        formatOvbVerdict({ ...SAMPLE_REPORT, ok: true, verdictKind: 'verified' }, catalog).label,
        formatOvbVerdict({ ...SAMPLE_REPORT, ok: false, verdictKind: 'untrusted_signer' }, catalog)
          .label,
        formatOvbVerdict({ ...SAMPLE_REPORT, ok: false, verdictKind: 'invalid_format' }, catalog)
          .label,
        formatOvbVerdict({ ...SAMPLE_REPORT, ok: false, verdictKind: 'policy_violation' }, catalog)
          .label,
        formatOvbVerdict(
          { ...SAMPLE_REPORT, ok: false, verdictKind: 'integrity_violation' },
          catalog,
        ).label,
      ]);
      expect(labels.size).toBe(5);
    }
  });
});
