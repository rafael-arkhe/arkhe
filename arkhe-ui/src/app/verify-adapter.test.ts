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

import { DEMO_OVB_TRUST_ROOT_JSON, getDemoOvbBytes } from './ovb-demo-fixture';
import {
  tamperAttestationJson,
  VALID_SAMPLE_ATTESTATION_JSON,
  VALID_SAMPLE_TRUST_ROOT_JSON,
} from './sample-fixtures';
import { OFFICIAL_RELEASE_TRUST_ROOT_JSON } from './trust-root-store';
import {
  createEphemeralVerifyApi,
  createWorkerVerifyApi,
  initVerifyFromBytes,
  type OvbVerificationReport,
  VerifyWorkerError,
  type VerifyWorkerLifecycleEvent,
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

  it('POSITIVO (.ovb): demo.ovb passa todas as 10 fases e 45 passos com ML-DSA-65, trust root e MMR', () => {
    const demoBytes = getDemoOvbBytes();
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

  it('NEGATIVO (.ovb trust root): pacote assinado por chave ML-DSA-65 fora do trust root falha na Fase 3 (passo 3.6)', () => {
    const demoBytes = getDemoOvbBytes();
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
  });

  it('NEGATIVO (.ovb tamper): alterar 1 byte no recibo #04 falha Integridade de ficheiros, Recibos AFiR e MMR', () => {
    const demoBytes = getDemoOvbBytes();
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

class MockSupervisedWorker implements WorkerLike {
  readonly posted: VerifyWorkerRequest[] = [];
  terminated = false;
  private messageListeners = new Set<(event: MessageEvent<VerifyWorkerResponse>) => void>();
  private errorListeners = new Set<(event: ErrorEvent) => void>();
  private messageErrorListeners = new Set<(event: MessageEvent) => void>();

  postMessage(message: VerifyWorkerRequest): void {
    this.posted.push(message);
  }
  terminate(): void {
    this.terminated = true;
  }
  addEventListener(type: string, listener: unknown): void {
    if (type === 'message')
      this.messageListeners.add(listener as (event: MessageEvent<VerifyWorkerResponse>) => void);
    if (type === 'error') this.errorListeners.add(listener as (event: ErrorEvent) => void);
    if (type === 'messageerror')
      this.messageErrorListeners.add(listener as (event: MessageEvent) => void);
  }
  removeEventListener(type: string, listener: unknown): void {
    if (type === 'message')
      this.messageListeners.delete(listener as (event: MessageEvent<VerifyWorkerResponse>) => void);
    if (type === 'error') this.errorListeners.delete(listener as (event: ErrorEvent) => void);
    if (type === 'messageerror')
      this.messageErrorListeners.delete(listener as (event: MessageEvent) => void);
  }
  emitMessage(data: VerifyWorkerResponse): void {
    const event = { data } as MessageEvent<VerifyWorkerResponse>;
    for (const listener of [...this.messageListeners]) listener(event);
  }
  emitError(message: string): void {
    const event = { message } as ErrorEvent;
    for (const listener of [...this.errorListeners]) listener(event);
  }
}

describe('createWorkerVerifyApi supervisão e recuperação automática', () => {
  it('reinicia automaticamente após falha do worker e conclui a próxima verificação .ovb', async () => {
    const workers: MockSupervisedWorker[] = [];
    const init = createWorkerVerifyApi(() => {
      const w = new MockSupervisedWorker();
      workers.push(w);
      return w;
    });
    workers[0].emitMessage({ type: 'ready' });
    const api = await init;

    const failed = api.verifyOvbBundle(getDemoOvbBytes(), DEMO_OVB_TRUST_ROOT_JSON);
    workers[0].emitError('worker crash');
    await expect(failed).rejects.toBeInstanceOf(VerifyWorkerError);
    expect(workers[0].terminated).toBe(true);
    expect(workers).toHaveLength(2);

    workers[1].emitMessage({ type: 'ready' });
    const recovered = api.verifyOvbBundle(getDemoOvbBytes(), DEMO_OVB_TRUST_ROOT_JSON);
    const posted = workers[1].posted.find((m) => m.type === 'verify-ovb');
    expect(posted).toBeDefined();
    if (posted && posted.type === 'verify-ovb') {
      const realReport = verify.verifyOvbBundle(getDemoOvbBytes(), DEMO_OVB_TRUST_ROOT_JSON);
      workers[1].emitMessage({ type: 'ovb-result', id: posted.id, report: realReport });
    }
    await expect(recovered).resolves.toMatchObject({ ok: true, passedPhases: 10 });
    api.dispose();
  });

  it('cancela por AbortSignal, abre disjuntor após 3 falhas em 60s e recupera via restart()', async () => {
    let clock = 1_000;
    const workers: MockSupervisedWorker[] = [];
    const events: VerifyWorkerLifecycleEvent[] = [];
    const init = createWorkerVerifyApi(
      () => {
        const w = new MockSupervisedWorker();
        workers.push(w);
        return w;
      },
      { maxCrashes: 3, crashWindowMs: 60_000, now: () => clock },
    );
    workers[0].emitMessage({ type: 'ready' });
    const api = await init;
    api.onLifecycleChange?.((e) => events.push(e));

    const controller = new AbortController();
    const aborted = api.verifyOvbBundle(getDemoOvbBytes(), undefined, {
      signal: controller.signal,
    });
    controller.abort();
    await expect(aborted).rejects.toMatchObject({ code: 'worker-aborted' });
    workers[1].emitMessage({ type: 'ready' });

    for (let i = 1; i <= 3; i += 1) {
      clock += 5_000;
      const active = workers[workers.length - 1];
      const req = api.verifyOvbBundle(getDemoOvbBytes());
      active.emitError(`crash-${i}`);
      await expect(req).rejects.toMatchObject({ code: 'worker-crash' });
      if (i < 3) {
        workers[workers.length - 1].emitMessage({ type: 'ready' });
      }
    }

    expect(events[events.length - 1]).toMatchObject({ kind: 'failed', circuitOpen: true });
    await expect(api.verifyOvbBundle(getDemoOvbBytes())).rejects.toMatchObject({
      code: 'worker-circuit-open',
    });

    const restartPromise = api.restart?.();
    workers[workers.length - 1].emitMessage({ type: 'ready' });
    await restartPromise;
    expect(events[events.length - 1]).toEqual({ kind: 'ready' });
    api.dispose();
  });
});

describe('createEphemeralVerifyApi — isolamento por verificação e encerramento garantido', () => {
  function createFakeWorker() {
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

    expect(workers.every((w) => w.isTerminated())).toBe(true);
  });
});
