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
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import {
  tamperAttestationJson,
  VALID_SAMPLE_ATTESTATION_JSON,
  VALID_SAMPLE_TRUST_ROOT_JSON,
} from './sample-fixtures';
import { initVerifyFromBytes } from './verify-adapter';

// ---------------------------------------------------------------------------
// O artefacto: `pkg-web` (wasm-bindgen --target web), gerado a partir do crate
// ---------------------------------------------------------------------------
const WASM_PATH = fileURLToPath(
  new URL(
    '../../../safe-core-monorepo/crates/arkhe-verify-wasm/pkg-web/arkhe_verify_wasm_bg.wasm',
    import.meta.url,
  ),
);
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

  it('v1-classic: verifica consistência RFC 6962 e Rekor SET (válidos e adulterados)', () => {
    const prevRoot = merkleTreeHash(leaves.slice(0, 2));
    // Prova de consistência RFC 6962 de tamanho 2 -> 5:
    // Para m=2 (potência de 2), PROOF(2, D[0:5]) = [MTH(D[2:4]), MTH(D[4:5])]
    const consistencyProof = cat(
      merkleTreeHash(leaves.slice(2, 4)),
      merkleTreeHash(leaves.slice(4, 5)),
    );
    expect(
      verify.verifyConsistency?.(2n, 5n, hex(prevRoot), hex(root), hex(consistencyProof)),
    ).toBe(true);
    const badConsistency = Buffer.from(consistencyProof);
    badConsistency[0] ^= 0xff;
    expect(verify.verifyConsistency?.(2n, 5n, hex(prevRoot), hex(root), hex(badConsistency))).toBe(
      false,
    );

    const logKey = keypairFromSeed(9);
    const bodyB64 = payload.toString('base64');
    const canonicalSetPayload = JSON.stringify({
      body: bodyB64,
      integratedTime: 1_700_000_000,
      logID: 'classic-log',
      logIndex: Number(LEAF_INDEX),
    });
    const setSig = signEd25519(null, Buffer.from(canonicalSetPayload), logKey.privateKey);
    const rekorSet = {
      body: bodyB64,
      integrated_time: 1_700_000_000,
      log_id: 'classic-log',
      log_index: Number(LEAF_INDEX),
      signed_entry_timestamp_b64: setSig.toString('base64'),
      log_public_key_hex: logKey.publicKeyHex,
      suite: 'v1-classic',
    };
    const extendedTrustRoot = JSON.stringify([...trustedKeys, logKey.publicKeyHex]);

    expect(verify.verifyRekorSet?.(JSON.stringify(rekorSet), extendedTrustRoot)).toBe(true);
    expect(
      verify.verifyRekorSet?.(JSON.stringify({ ...rekorSet, log_index: 999 }), extendedTrustRoot),
    ).toBe(false);

    const fullClassic = {
      ...attestation,
      suite: 'v1-classic',
      consistency_proof: {
        previous_tree_size: 2,
        previous_root_hex: hex(prevRoot),
        proof_hex: hex(consistencyProof),
      },
      rekor_set: rekorSet,
    };
    expect(verify.verifyAttestation(JSON.stringify(fullClassic), extendedTrustRoot)).toEqual({
      suite: 'v1-classic',
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      consistency: true,
      set: true,
      error: null,
    });
  });

  it('v2-pqc (BLAKE3 + ML-DSA-65 + MMR): valida bundle completo e detecta adulteração por estágio', () => {
    const fixturePath = fileURLToPath(new URL('./v2-pqc-fixture.json', import.meta.url));
    const fixture = JSON.parse(readFileSync(fixturePath, 'utf8')) as {
      attestation: Record<string, unknown>;
      trustRoot: string[];
    };
    const pqcTrustRoot = JSON.stringify(fixture.trustRoot);
    const validJson = JSON.stringify(fixture.attestation);

    expect(verify.verifyAttestation(validJson, pqcTrustRoot)).toEqual({
      suite: 'v2-pqc',
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      consistency: true,
      set: true,
      error: null,
    });

    // Adulteração do digest BLAKE3
    const badDigest = verify.verifyAttestation(
      JSON.stringify({ ...fixture.attestation, payload_blake3_hex: '00'.repeat(32) }),
      pqcTrustRoot,
    );
    expect(badDigest).toMatchObject({
      suite: 'v2-pqc',
      ok: false,
      sha256: false,
      signature: true,
      inclusion: true,
      quorum: true,
      consistency: true,
      set: true,
    });

    // Adulteração da assinatura ML-DSA-65
    const sigHex = fixture.attestation.signature_hex as string;
    const tamperedSig =
      (Number.parseInt(sigHex.slice(0, 2), 16) ^ 0xff).toString(16).padStart(2, '0') +
      sigHex.slice(2);
    const badSig = verify.verifyAttestation(
      JSON.stringify({ ...fixture.attestation, signature_hex: tamperedSig }),
      pqcTrustRoot,
    );
    expect(badSig).toMatchObject({
      suite: 'v2-pqc',
      ok: false,
      sha256: true,
      signature: false,
      inclusion: true,
      quorum: true,
      consistency: true,
      set: true,
    });

    // Adulteração da prova de inclusão MMR
    const proofHex = fixture.attestation.merkle_proof_hex as string;
    const tamperedProof =
      (Number.parseInt(proofHex.slice(0, 2), 16) ^ 0xff).toString(16).padStart(2, '0') +
      proofHex.slice(2);
    const badInclusion = verify.verifyAttestation(
      JSON.stringify({ ...fixture.attestation, merkle_proof_hex: tamperedProof }),
      pqcTrustRoot,
    );
    expect(badInclusion).toMatchObject({
      suite: 'v2-pqc',
      ok: false,
      sha256: true,
      signature: true,
      inclusion: false,
      quorum: true,
      consistency: true,
      set: true,
    });

    // Adulteração da prova de consistência MMR
    const cp = fixture.attestation.consistency_proof as Record<string, unknown>;
    const badConsistency = verify.verifyAttestation(
      JSON.stringify({
        ...fixture.attestation,
        consistency_proof: { ...cp, previous_root_hex: 'ff'.repeat(32) },
      }),
      pqcTrustRoot,
    );
    expect(badConsistency).toMatchObject({
      suite: 'v2-pqc',
      ok: false,
      consistency: false,
      set: true,
    });

    // Adulteração do Rekor SET ML-DSA-65
    const setObj = fixture.attestation.rekor_set as Record<string, unknown>;
    const badSet = verify.verifyAttestation(
      JSON.stringify({
        ...fixture.attestation,
        rekor_set: { ...setObj, log_index: 999 },
      }),
      pqcTrustRoot,
    );
    expect(badSet).toMatchObject({
      suite: 'v2-pqc',
      ok: false,
      consistency: true,
      set: false,
    });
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
});
