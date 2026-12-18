// @vitest-environment node
/**
 * Integração WASM (Fase 4) — o teste que prova que o alvo `web` do
 * `arkhe-verify-wasm` carrega e devolve um veredito **real**.
 *
 * Duas coisas tornam isto uma prova e não uma tautologia:
 *
 * 1. O módulo é inicializado **pelos bytes** lidos do `pkg-web` (`initSync`),
 *    pelo **mesmo** `verify-adapter` que a app usa — não há mock nem cópia da
 *    lógica de verificação no lado do JS.
 * 2. A atestação de teste é construída aqui, em JavaScript, com oráculos
 *    independentes do Rust: SHA-256 e Ed25519 vêm de `node:crypto` e a árvore
 *    Merkle segue o RFC 6962 §2.1/§2.1.1 implementado à mão. O WASM concordar
 *    com isto é concordância entre implementações, não consigo mesmo.
 *
 * `@vitest-environment node`: o ambiente jsdom substitui o `import.meta.url`
 * por um URL `http://`, e este ficheiro precisa de `file:` para localizar o
 * `.wasm` no disco (mesmo motivo que `test/contrast.test.ts`).
 */
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  type KeyObject,
  sign as signEd25519,
} from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';

import { describe, expect, it, vi } from 'vitest';

import { loadDemoOvbBytes } from './ovb-demo-fixture';
import {
  tamperAttestationJson,
  VALID_SAMPLE_ATTESTATION_JSON,
  VALID_SAMPLE_TRUST_ROOT_JSON,
} from './sample-fixtures';
import { DEMO_OVB_TRUST_ROOT_JSON, OFFICIAL_RELEASE_TRUST_ROOT_JSON } from './trust-root-store';
import {
  createEphemeralVerifyApi,
  initVerifyFromBytes,
  type OvbVerificationReport,
  type WorkerLike,
} from './verify-adapter';
import type { VerifyWorkerRequest, VerifyWorkerResponse } from './verify-protocol';

// ---------------------------------------------------------------------------
// O artefato: `@arkhe/verify-wasm` (wasm-bindgen --target web), gerado a partir do crate
// ---------------------------------------------------------------------------
const require = createRequire(import.meta.url);
const WASM_PATH = require.resolve('@arkhe/verify-wasm/arkhe_verify_wasm_bg.wasm');
const wasmBytes = readFileSync(WASM_PATH);

/** A app e o teste usam a mesma instância: `initSync` é idempotente. */
const verify = initVerifyFromBytes(wasmBytes);

// ---------------------------------------------------------------------------
// Oráculo independente — node:crypto + RFC 6962 escrito à mão
// ---------------------------------------------------------------------------
const sha256 = (bytes: Uint8Array): Buffer => createHash('sha256').update(bytes).digest();
const hex = (bytes: Uint8Array): string => Buffer.from(bytes).toString('hex');
const cat = (...parts: Uint8Array[]): Buffer =>
  Buffer.concat(parts.map((part) => Buffer.from(part)));

// MTH({}) = SHA-256(); MTH({d0}) = SHA-256(0x00 ∥ d0);
// MTH(D[n]) = SHA-256(0x01 ∥ MTH(D[0:k]) ∥ MTH(D[k:n])), k = maior potência de 2 < n
const leafHash = (data: Uint8Array): Buffer => sha256(cat(Buffer.from([0x00]), data));
const nodeHash = (left: Uint8Array, right: Uint8Array): Buffer =>
  sha256(cat(Buffer.from([0x01]), left, right));

function largestPowerOfTwoBelow(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

function merkleTreeHash(leaves: readonly Uint8Array[]): Buffer {
  if (leaves.length === 0) return sha256(Buffer.alloc(0));
  if (leaves.length === 1) return leafHash(leaves[0]);
  const k = largestPowerOfTwoBelow(leaves.length);
  return nodeHash(merkleTreeHash(leaves.slice(0, k)), merkleTreeHash(leaves.slice(k)));
}

/** PATH(m, D[n]) — RFC 6962 §2.1.1, de baixo para cima. */
function merklePath(index: number, leaves: readonly Uint8Array[]): Buffer[] {
  if (leaves.length === 1) return [];
  const k = largestPowerOfTwoBelow(leaves.length);
  if (index < k) return [...merklePath(index, leaves.slice(0, k)), merkleTreeHash(leaves.slice(k))];
  return [...merklePath(index - k, leaves.slice(k)), merkleTreeHash(leaves.slice(0, k))];
}

// Chaves Ed25519 determinísticas a partir de uma semente: PKCS#8 na entrada,
// SPKI na saída, para não depender de RNG nem de nada do crate.
const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function keypairFromSeed(seed: number): { privateKey: KeyObject; publicKeyHex: string } {
  const privateKey = createPrivateKey({
    key: cat(PKCS8_PREFIX, Buffer.alloc(32, seed)),
    format: 'der',
    type: 'pkcs8',
  });
  const spki = createPublicKey(privateKey).export({ format: 'der', type: 'spki' }) as Buffer;
  return { privateKey, publicKeyHex: hex(spki.subarray(spki.length - 32)) };
}

const be64 = (value: bigint): Buffer => {
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64BE(value);
  return buffer;
};

// ---------------------------------------------------------------------------
// A atestação de teste (fixture) — construída inteiramente do lado do JS
// ---------------------------------------------------------------------------
const LEAF_INDEX = 2n;
const TREE_SIZE = 5n;
const leaves = [0, 1, 2, 3, 4].map((i) => Buffer.from(`artifact-${i}`));
const root = merkleTreeHash(leaves);
const proof = Buffer.concat(merklePath(Number(LEAF_INDEX), leaves));
const payload = leaves[Number(LEAF_INDEX)];
const payloadDigest = sha256(payload);

// subject = "arkhe-attestation/v1" ∥ SHA-256(payload) ∥ root ∥ leaf_index ∥ tree_size
const subject = cat(
  Buffer.from('arkhe-attestation/v1'),
  payloadDigest,
  root,
  be64(LEAF_INDEX),
  be64(TREE_SIZE),
);

const signer = keypairFromSeed(1);
const witnesses = [keypairFromSeed(2), keypairFromSeed(3)];
const trustedKeys = [signer, ...witnesses].map((keypair) => keypair.publicKeyHex);
const trustRootJson = JSON.stringify(trustedKeys);

const attestation = {
  payload_b64: payload.toString('base64'),
  payload_sha256_hex: hex(payloadDigest),
  merkle_leaf_index: Number(LEAF_INDEX),
  merkle_tree_size: Number(TREE_SIZE),
  merkle_proof_hex: hex(proof),
  merkle_root_hex: hex(root),
  signer_public_key_hex: signer.publicKeyHex,
  signature_hex: hex(signEd25519(null, subject, signer.privateKey)),
  witnesses: witnesses.map((keypair) => ({
    public_key_hex: keypair.publicKeyHex,
    signature_hex: hex(signEd25519(null, subject, keypair.privateKey)),
  })),
  quorum_threshold: 2,
};
const attestationJson = JSON.stringify(attestation);

// ---------------------------------------------------------------------------
// Testes
// ---------------------------------------------------------------------------
describe('verify-adapter sobre o alvo `web` do arkhe-verify-wasm', () => {
  it('carrega o artefacto do pkg-web: bytes com o magic do WebAssembly', () => {
    expect(wasmBytes.length).toBeGreaterThan(0);
    expect([...wasmBytes.subarray(0, 4)]).toEqual([0x00, 0x61, 0x73, 0x6d]); // "\0asm"
  });

  it('POSITIVO: atestação válida -> ok, com os quatro estágios a concordar', () => {
    expect(verify.verifyAttestation(attestationJson, trustRootJson)).toEqual({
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

  it('NEGATIVO (assinatura): assinatura zerada -> só o estágio `signature` falha', () => {
    const report = verify.verifyAttestation(
      JSON.stringify({ ...attestation, signature_hex: '00'.repeat(64) }),
      trustRootJson,
    );

    expect(report).toMatchObject({
      ok: false,
      sha256: true,
      signature: false,
      inclusion: true,
      quorum: true,
    });
    expect(report.error).toBeTypeOf('string');
  });

  it('NEGATIVO (quórum): limiar 3 com 2 testemunhas -> só o estágio `quorum` falha', () => {
    const report = verify.verifyAttestation(
      JSON.stringify({ ...attestation, quorum_threshold: 3 }),
      trustRootJson,
    );

    expect(report).toMatchObject({
      ok: false,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: false,
    });
  });

  it('NEGATIVO (inclusão): prova adulterada -> só o estágio `inclusion` falha', () => {
    const tampered = Buffer.from(proof);
    tampered[0] ^= 0x01;

    const report = verify.verifyAttestation(
      JSON.stringify({ ...attestation, merkle_proof_hex: hex(tampered) }),
      trustRootJson,
    );

    expect(report).toMatchObject({
      ok: false,
      sha256: true,
      signature: true,
      inclusion: false,
      quorum: true,
    });
  });

  it('entrada não confiável devolve um relatório, não uma exceção', () => {
    expect(() => verify.verifyAttestation('não é json', trustRootJson)).not.toThrow();

    const report = verify.verifyAttestation('não é json', trustRootJson);
    expect(report.ok).toBe(false);
    expect(report.error).toBeTypeOf('string');

    // Um trust root que não se interpreta não confia em nada.
    expect(verify.verifyAttestation(attestationJson, 'não é json')).toMatchObject({
      ok: false,
      sha256: false,
      signature: false,
      inclusion: false,
      quorum: false,
    });
  });

  it('fixture estática do navegador passa os quatro estágios e tamperAttestationJson falha só `inclusion`', () => {
    expect(VALID_SAMPLE_ATTESTATION_JSON).toBe(attestationJson);
    expect(VALID_SAMPLE_TRUST_ROOT_JSON).toBe(trustRootJson);

    expect(
      verify.verifyAttestation(VALID_SAMPLE_ATTESTATION_JSON, VALID_SAMPLE_TRUST_ROOT_JSON),
    ).toEqual({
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

    const tampered = tamperAttestationJson(VALID_SAMPLE_ATTESTATION_JSON);
    expect(tampered).not.toBe(VALID_SAMPLE_ATTESTATION_JSON);
    expect(verify.verifyAttestation(tampered, VALID_SAMPLE_TRUST_ROOT_JSON)).toMatchObject({
      ok: false,
      sha256: true,
      signature: true,
      inclusion: false,
      quorum: true,
    });

    // Fallback para `signature_hex` quando não há `merkle_proof_hex` válido
    const withoutProof = JSON.stringify({ ...attestation, merkle_proof_hex: '' });
    const tamperedSig = tamperAttestationJson(withoutProof);
    expect(verify.verifyAttestation(tamperedSig, VALID_SAMPLE_TRUST_ROOT_JSON)).toMatchObject({
      ok: false,
      sha256: true,
      signature: false,
      quorum: true,
    });

    // Fallback seguro para JSON malformado
    expect(tamperAttestationJson('não é json')).toBe(tampered);
  });

  it('validateTrustRoot delega em TrustRoot::parse e devolve contagem, impressões digitais e erros', () => {
    const valid = verify.validateTrustRoot(VALID_SAMPLE_TRUST_ROOT_JSON);
    expect(valid.ok).toBe(true);
    expect(valid.keyCount).toBe(3);
    expect(valid.fingerprints).toHaveLength(3);
    expect(valid.fingerprints.every((fp) => /^[0-9a-f]{4}…[0-9a-f]{4}$/.test(fp))).toBe(true);
    expect(valid.error).toBeNull();

    const empty = verify.validateTrustRoot('[]');
    expect(empty).toEqual({
      ok: true,
      keyCount: 0,
      fingerprints: [],
      error: null,
    });

    const malformed = verify.validateTrustRoot('não é json');
    expect(malformed.ok).toBe(false);
    expect(malformed.keyCount).toBe(0);
    expect(malformed.fingerprints).toEqual([]);
    expect(malformed.error).toContain('trust root inválido');

    const wrongLength = verify.validateTrustRoot('["abcd"]');
    expect(wrongLength.ok).toBe(false);
    expect(wrongLength.keyCount).toBe(0);
    expect(wrongLength.error).toContain('esperava 32 bytes');
  });

  it('POSITIVO (.ovb): demo.ovb passa todas as 10 fases e 45 passos com ML-DSA-65, trust root e MMR', async () => {
    const demoBytes = await loadDemoOvbBytes();
    const report = verify.verifyOvbBundle(demoBytes, OFFICIAL_RELEASE_TRUST_ROOT_JSON);

    expect(report.ok).toBe(true);
    expect(report.passedPhases).toBe(10);
    expect(report.totalPhases).toBe(10);
    expect(report.passedChecks).toBe(45);
    expect(report.totalChecks).toBe(45);
    expect(report.phases[2].ok).toBe(true);
    expect(report.phases[2].checks.find((c) => c.id === '3.6')?.ok).toBe(true);
    expect(report.metadata.algorithm).toBe('ML-DSA-65 / BLAKE3');
    expect(report.metadata.receiptCount).toBe(12);
    expect(report.receipts).toHaveLength(12);
    expect(report.receipts.every((r) => r.ok)).toBe(true);
    expect(report.error).toBeNull();
  });

  it('NEGATIVO (.ovb trust root): pacote assinado por chave ML-DSA-65 fora do trust root falha na Fase 3 (passo 3.6)', async () => {
    const demoBytes = await loadDemoOvbBytes();
    const report = verify.verifyOvbBundle(demoBytes, VALID_SAMPLE_TRUST_ROOT_JSON);

    expect(report.ok).toBe(false);
    expect(report.phases[2].ok).toBe(false); // 3. Assinatura ML-DSA-65
    const check36 = report.phases[2].checks.find((c) => c.id === '3.6');
    expect(check36).toBeDefined();
    expect(check36?.ok).toBe(false);
    expect(report.error).toContain('trust root');

    // Trust root vazio também deve falhar de forma fechada
    const emptyRootReport = verify.verifyOvbBundle(demoBytes, '[]');
    expect(emptyRootReport.ok).toBe(false);
    expect(emptyRootReport.phases[2].ok).toBe(false);

    // Trust root omitido ou string vazia falha fechado na Fase 3.6 (OVB_NO_TRUST_ROOT)
    for (const omittedReport of [
      verify.verifyOvbBundle(demoBytes),
      verify.verifyOvbBundle(demoBytes, ''),
    ]) {
      expect(omittedReport.ok).toBe(false);
      expect(omittedReport.verdictKind).toBe('untrusted_signer');
      expect(omittedReport.phases[2].ok).toBe(false);
      const omittedCheck36 = omittedReport.phases[2].checks.find((c) => c.id === '3.6');
      expect(omittedCheck36).toBeDefined();
      expect(omittedCheck36?.ok).toBe(false);
      if (omittedCheck36?.code !== undefined) {
        expect(omittedCheck36.code).toBe('OVB_NO_TRUST_ROOT');
      }
    }
  });

  it('NEGATIVO (.ovb tamper): alterar 1 byte no recibo #04 falha Integridade de ficheiros, Recibos AFiR e MMR', async () => {
    const demoBytes = await loadDemoOvbBytes();
    const tampered = verify.tamperOvbReceiptByte(demoBytes, 3);
    expect(tampered.length).toBeGreaterThan(0);

    const report = verify.verifyOvbBundle(tampered, DEMO_OVB_TRUST_ROOT_JSON);
    expect(report.ok).toBe(false);
    expect(report.phases[0].ok).toBe(true); // 1. Parse ZIP
    expect(report.phases[2].ok).toBe(true); // 3. Assinatura ML-DSA-65
    expect(report.phases[4].ok).toBe(false); // 5. Integridade de ficheiros
    expect(report.phases[4].error).toContain('receipts/04.cbor');
    expect(report.phases[7].ok).toBe(false); // 8. Recibos AFiR (11/12)
    expect(report.phases[7].passedChecks).toBe(11);
    expect(report.phases[8].ok).toBe(false); // 9. Prova de consistência MMR
    expect(report.phases[9].ok).toBe(false); // 10. Veredito final
    expect(report.receipts[3].ok).toBe(false);
  });

  it('entrada .ovb malformada devolve relatório estruturado sem lançar exceção', () => {
    const malformed = new TextEncoder().encode('não é um pacote zip');
    expect(() => verify.verifyOvbBundle(malformed, DEMO_OVB_TRUST_ROOT_JSON)).not.toThrow();
    const report = verify.verifyOvbBundle(malformed, DEMO_OVB_TRUST_ROOT_JSON);
    expect(report.ok).toBe(false);
    expect(report.totalPhases).toBe(10);
    expect(report.phases[0].ok).toBe(false);
    expect(report.error).toBeTypeOf('string');
  });
});

describe('createEphemeralVerifyApi — isolamento por verificação e encerramento garantido', () => {
  function createFakeWorker() {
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
      postMessage(...args: [message: VerifyWorkerRequest, transfer?: Transferable[]]) {
        const [message, transfer] = args;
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
      emitMessage(data: VerifyWorkerResponse) {
        const event = { data } as MessageEvent<VerifyWorkerResponse>;
        for (const listener of [...messageListeners]) listener(event);
      },
      emitError(message: string) {
        const event = { message } as ErrorEvent;
        for (const listener of [...errorListeners]) listener(event);
      },
    };
  }

  const dummyReport: OvbVerificationReport = {
    ok: true,
    verdictKind: 'verified',
    passedPhases: 10,
    totalPhases: 10,
    passedChecks: 45,
    totalChecks: 45,
    phases: [],
    metadata: {
      formatVersion: 2,
      bundleId: 'abc',
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: 'def',
      computedMmrRoot: 'def',
      wasmDigest: null,
      policyDigest: null,
      receiptCount: 1,
      archiveBytes: 4,
    },
    receipts: [],
    error: null,
  };

  it('encerra o worker efêmero em sucesso, erro, crash, timeout, cancelamento e dispose sem órfãos', async () => {
    const workers: ReturnType<typeof createFakeWorker>[] = [];
    const api = createEphemeralVerifyApi({
      createWorker: () => {
        const w = createFakeWorker();
        workers.push(w);
        return w.worker;
      },
      defaultTimeoutMs: 5_000,
    });

    // 1. Sucesso
    const p1 = api.verifyOvbBundle(new Uint8Array([1, 2]));
    workers[0].emitMessage({ type: 'ready' });
    const req1 = workers[0].posted[1];
    workers[0].emitMessage({
      type: 'ovb-result',
      id: req1 && 'id' in req1 ? req1.id : 1,
      report: dummyReport,
    });
    await expect(p1).resolves.toEqual(dummyReport);
    expect(workers[0].isTerminated()).toBe(true);

    // 2. Erro de execução no worker
    const p2 = api.verifyOvbBundle(new Uint8Array([3, 4]));
    workers[1].emitMessage({ type: 'ready' });
    const req2 = workers[1].posted[1];
    workers[1].emitMessage({
      type: 'error',
      id: req2 && 'id' in req2 ? req2.id : 2,
      message: 'corrupted archive',
    });
    await expect(p2).rejects.toThrow('corrupted archive');
    expect(workers[1].isTerminated()).toBe(true);

    // 3. Crash fatal do worker
    const p3 = api.tamperOvbReceiptByte(new Uint8Array([5]), 0);
    workers[2].emitError('RuntimeError: unreachable');
    await expect(p3).rejects.toThrow(/\[ERR_WORKER_CRASH\]/);
    expect(workers[2].isTerminated()).toBe(true);

    // 4. Timeout
    vi.useFakeTimers();
    try {
      const p4 = api.verifyOvbBundle(new Uint8Array([6]), undefined, { timeoutMs: 25 });
      vi.advanceTimersByTime(30);
      await expect(p4).rejects.toThrow(/\[ERR_WORKER_TIMEOUT\]/);
      expect(workers[3].isTerminated()).toBe(true);
    } finally {
      vi.useRealTimers();
    }

    // 5. AbortSignal
    const abortController = new AbortController();
    const p5 = api.verifyOvbBundle(new Uint8Array([7]), undefined, {
      signal: abortController.signal,
    });
    abortController.abort();
    await expect(p5).rejects.toThrow(/\[ERR_WORKER_ABORTED\]/);
    expect(workers[4].isTerminated()).toBe(true);

    // 6. AbortSignal pré-abortado não cria worker
    const preAborted = new AbortController();
    preAborted.abort();
    await expect(
      api.verifyOvbBundle(new Uint8Array([8]), undefined, { signal: preAborted.signal }),
    ).rejects.toThrow(/\[ERR_WORKER_ABORTED\]/);
    expect(workers).toHaveLength(5);

    // 7. dispose() encerra workers em voo
    const p6 = api.verifyOvbBundle(new Uint8Array([9]));
    expect(workers[5].isTerminated()).toBe(false);
    api.dispose();
    await expect(p6).rejects.toThrow(/\[ERR_WORKER_ABORTED\]/);
    expect(workers[5].isTerminated()).toBe(true);

    // Every single spawned worker has been terminated (zero orphans)
    expect(workers.every((w) => w.isTerminated())).toBe(true);
  });

  it('passa Blob diretamente ao worker efêmero e sobrevive a retentativas após crash e timeout', async () => {
    const workers: ReturnType<typeof createFakeWorker>[] = [];
    const api = createEphemeralVerifyApi({
      createWorker: () => {
        const w = createFakeWorker();
        workers.push(w);
        return w.worker;
      },
      defaultTimeoutMs: 5_000,
    });

    const bundleBlob = new Blob([new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x05])]);

    // 1. Crash on first attempt with Blob
    const crashAttempt = api.verifyOvbBundle(bundleBlob);
    workers[0].emitMessage({ type: 'ready' });
    const req1 = workers[0].posted[1];
    expect(req1?.type === 'verify-ovb' && req1.bundleBytes).toBe(bundleBlob);
    workers[0].emitError('RuntimeError: memory access out of bounds');
    await expect(crashAttempt).rejects.toThrow(/\[ERR_WORKER_CRASH\]/);
    expect(workers[0].isTerminated()).toBe(true);

    // 2. Timeout on second attempt with the same Blob
    vi.useFakeTimers();
    try {
      const timeoutAttempt = api.verifyOvbBundle(bundleBlob, undefined, { timeoutMs: 20 });
      workers[1].emitMessage({ type: 'ready' });
      const req2 = workers[1].posted[1];
      expect(req2?.type === 'verify-ovb' && req2.bundleBytes).toBe(bundleBlob);
      vi.advanceTimersByTime(25);
      await expect(timeoutAttempt).rejects.toThrow(/\[ERR_WORKER_TIMEOUT\]/);
      expect(workers[1].isTerminated()).toBe(true);
    } finally {
      vi.useRealTimers();
    }

    // 3. Retry with the exact same Blob succeeds and Blob contents remain intact
    const retryAttempt = api.verifyOvbBundle(bundleBlob);
    workers[2].emitMessage({ type: 'ready' });
    const req3 = workers[2].posted[1];
    expect(req3?.type === 'verify-ovb' && req3.bundleBytes).toBe(bundleBlob);
    workers[2].emitMessage({
      type: 'ovb-result',
      id: req3 && 'id' in req3 ? req3.id : 3,
      report: dummyReport,
    });
    await expect(retryAttempt).resolves.toEqual(dummyReport);
    expect(workers[2].isTerminated()).toBe(true);

    // 4. Tamper also forwards Blob directly without main-thread copy
    const tamperAttempt = api.tamperOvbReceiptByte(bundleBlob, 3);
    workers[3].emitMessage({ type: 'ready' });
    const req4 = workers[3].posted[1];
    expect(req4?.type === 'tamper-ovb' && req4.bundleBytes).toBe(bundleBlob);
    const tamperedBytes = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x04]);
    workers[3].emitMessage({
      type: 'tamper-result',
      id: req4 && 'id' in req4 ? req4.id : 4,
      bundleBytes: tamperedBytes,
    });
    await expect(tamperAttempt).resolves.toBe(tamperedBytes);
    expect(workers[3].isTerminated()).toBe(true);

    // Blob remains readable and untouched across all attempts
    expect(bundleBlob.size).toBe(5);
    expect(new Uint8Array(await bundleBlob.arrayBuffer())).toEqual(
      new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0x05]),
    );
  });

  it('mantém structured clone por padrão e transfere ArrayBuffer exclusivo apenas com transfer: true', async () => {
    const workers: ReturnType<typeof createFakeWorker>[] = [];
    const api = createEphemeralVerifyApi({
      createWorker: () => {
        const w = createFakeWorker();
        workers.push(w);
        return w.worker;
      },
      defaultTimeoutMs: 5_000,
    });

    // 1. Default verifyOvbBundle MUST NOT pass a transfer list
    const retained = new Uint8Array([1, 2, 3, 4]);
    const pDefault = api.verifyOvbBundle(retained);
    workers[0].emitMessage({ type: 'ready' });
    expect(workers[0].postCalls[1].args).toHaveLength(1);
    expect(workers[0].postCalls[1].transfer).toBeUndefined();
    const req0 = workers[0].posted[1];
    workers[0].emitMessage({
      type: 'ovb-result',
      id: req0 && 'id' in req0 ? req0.id : 1,
      report: dummyReport,
    });
    await expect(pDefault).resolves.toEqual(dummyReport);

    // 2. Opt-in verifyOvbBundle with transfer: true transfers [bytes.buffer]
    const transferableVerify = new Uint8Array([5, 6, 7, 8]);
    const pTransferVerify = api.verifyOvbBundle(transferableVerify, undefined, { transfer: true });
    workers[1].emitMessage({ type: 'ready' });
    expect(workers[1].postCalls[1].args).toHaveLength(2);
    expect(workers[1].postCalls[1].transfer).toEqual([transferableVerify.buffer]);
    expect(workers[1].postCalls[1].transfer?.[0]).toBe(transferableVerify.buffer);
    const req1 = workers[1].posted[1];
    workers[1].emitMessage({
      type: 'ovb-result',
      id: req1 && 'id' in req1 ? req1.id : 2,
      report: dummyReport,
    });
    await expect(pTransferVerify).resolves.toEqual(dummyReport);

    // 3. Opt-in tamperOvbReceiptByte with transfer: true transfers [bytes.buffer]
    const transferableTamper = new Uint8Array([9, 10, 11, 12]);
    const pTransferTamper = api.tamperOvbReceiptByte(transferableTamper, 1, { transfer: true });
    workers[2].emitMessage({ type: 'ready' });
    expect(workers[2].postCalls[1].args).toHaveLength(2);
    expect(workers[2].postCalls[1].transfer).toEqual([transferableTamper.buffer]);
    expect(workers[2].postCalls[1].transfer?.[0]).toBe(transferableTamper.buffer);
    const req2 = workers[2].posted[1];
    workers[2].emitMessage({
      type: 'tamper-result',
      id: req2 && 'id' in req2 ? req2.id : 3,
      bundleBytes: new Uint8Array([99]),
    });
    await expect(pTransferTamper).resolves.toEqual(new Uint8Array([99]));

    // 4. Subview with transfer: true MUST call postMessage with 1 argument
    const subview = new Uint8Array([1, 2, 3, 4]).subarray(1, 3);
    const pSubview = api.verifyOvbBundle(subview, undefined, { transfer: true });
    workers[3].emitMessage({ type: 'ready' });
    expect(workers[3].postCalls[1].args).toHaveLength(1);
    expect(workers[3].postCalls[1].transfer).toBeUndefined();
    const req3 = workers[3].posted[1];
    workers[3].emitMessage({
      type: 'ovb-result',
      id: req3 && 'id' in req3 ? req3.id : 4,
      report: dummyReport,
    });
    await expect(pSubview).resolves.toEqual(dummyReport);

    // 5. Empty Uint8Array with transfer: true MUST call postMessage with 1 argument
    const empty = new Uint8Array(0);
    const pEmpty = api.tamperOvbReceiptByte(empty, 0, { transfer: true });
    workers[4].emitMessage({ type: 'ready' });
    expect(workers[4].postCalls[1].args).toHaveLength(1);
    expect(workers[4].postCalls[1].transfer).toBeUndefined();
    const req4 = workers[4].posted[1];
    workers[4].emitMessage({
      type: 'tamper-result',
      id: req4 && 'id' in req4 ? req4.id : 5,
      bundleBytes: new Uint8Array(0),
    });
    await expect(pEmpty).resolves.toEqual(new Uint8Array(0));
  });
});
