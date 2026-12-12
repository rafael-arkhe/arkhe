import { describe, expect, it } from 'vitest';

import {
  classifyParsedJson,
  formatFileSize,
  MAX_FILE_BYTES,
  parseIntakeFiles,
  roleLabel,
} from './intake-parser';

function makeFile(name: string, content: string, type = 'application/json'): File {
  return new File([content], name, { type });
}

const SAMPLE_ATTESTATION = {
  payload_b64: 'YXJ0aWZhY3QtMg==',
  payload_sha256_hex: 'a'.repeat(64),
  merkle_leaf_index: 2,
  merkle_tree_size: 5,
  merkle_proof_hex: 'b'.repeat(64),
  merkle_root_hex: 'c'.repeat(64),
  signer_public_key_hex: 'd'.repeat(64),
  signature_hex: 'e'.repeat(128),
  witnesses: [],
  quorum_threshold: 2,
};

const SAMPLE_TRUST_ROOT = ['1'.repeat(64), '2'.repeat(64)];

describe('intake-parser', () => {
  it('classifica um ficheiro de atestação e um trust root em conjunto', async () => {
    const attestationFile = makeFile('attestation.json', JSON.stringify(SAMPLE_ATTESTATION));
    const trustRootFile = makeFile('trust-root.json', JSON.stringify(SAMPLE_TRUST_ROOT));

    const result = await parseIntakeFiles([attestationFile, trustRootFile]);

    expect(result.errors).toEqual([]);
    expect(result.attestationJson).toBe(JSON.stringify(SAMPLE_ATTESTATION));
    expect(result.trustRootJson).toBe(JSON.stringify(SAMPLE_TRUST_ROOT));
    expect(result.attached).toHaveLength(2);
    expect(result.attached.map((f) => [f.name, f.role])).toEqual([
      ['attestation.json', 'attestation'],
      ['trust-root.json', 'trust-root'],
    ]);
  });

  it('classifica um objecto JSON combinado com atestação e trust_root', async () => {
    const combined = {
      attestation: SAMPLE_ATTESTATION,
      trust_root: SAMPLE_TRUST_ROOT,
    };
    const file = makeFile('combined.json', JSON.stringify(combined));

    const result = await parseIntakeFiles([file]);

    expect(result.errors).toEqual([]);
    expect(JSON.parse(result.attestationJson ?? '')).toEqual(SAMPLE_ATTESTATION);
    expect(JSON.parse(result.trustRootJson ?? '')).toEqual(SAMPLE_TRUST_ROOT);
    expect(result.attached).toHaveLength(1);
    expect(result.attached[0].role).toBe('bundle');
  });

  it('rejeita pacotes .ovb com mensagem em português europeu antes de analisar JSON', async () => {
    const ovbFile = makeFile('modelo.OVB', 'PK\u0003\u0004binary-zip', 'application/octet-stream');

    const result = await parseIntakeFiles([ovbFile]);

    expect(result.attached).toEqual([]);
    expect(result.attestationJson).toBeUndefined();
    expect(result.trustRootJson).toBeUndefined();
    expect(result.errors).toHaveLength(1);
    expect(result.errors[0]).toContain('.ovb');
    expect(result.errors[0]).toContain('.json');
  });

  it('rejeita ficheiros com assinatura ZIP mesmo renomeados para .json', async () => {
    const zipFile = makeFile('disguised.json', 'PK\u0003\u0004zip-contents');

    const result = await parseIntakeFiles([zipFile]);

    expect(result.attached).toEqual([]);
    expect(result.errors).toHaveLength(1);
    expect(result.errors[0]).toContain('.ovb');
  });

  it('rejeita ficheiros maiores do que 5 MB', async () => {
    const oversized = makeFile('enorme.json', 'x'.repeat(MAX_FILE_BYTES + 1));

    const result = await parseIntakeFiles([oversized]);

    expect(result.attached).toEqual([]);
    expect(result.errors).toHaveLength(1);
    expect(result.errors[0]).toContain('5 MB');
  });

  it('rejeita JSON malformado com erro claro', async () => {
    const broken = makeFile('broken.json', '{ "payload_b64": ');

    const result = await parseIntakeFiles([broken]);

    expect(result.attached).toEqual([]);
    expect(result.errors).toHaveLength(1);
    expect(result.errors[0]).toContain('JSON válido');
  });

  it('rejeita JSON válido mas de forma desconhecida', async () => {
    const unknown = makeFile('random.json', JSON.stringify({ hello: 'world' }));

    const result = await parseIntakeFiles([unknown]);

    expect(result.attached).toEqual([]);
    expect(result.errors).toHaveLength(1);
    expect(result.errors[0]).toContain('não corresponde');
  });

  it('aceita ficheiros válidos mesmo quando outro ficheiro no mesmo lote falha', async () => {
    const valid = makeFile('trust-root.json', JSON.stringify(SAMPLE_TRUST_ROOT));
    const invalid = makeFile('bundle.ovb', 'raw');

    const result = await parseIntakeFiles([valid, invalid]);

    expect(result.attached).toHaveLength(1);
    expect(result.attached[0].role).toBe('trust-root');
    expect(result.trustRootJson).toBe(JSON.stringify(SAMPLE_TRUST_ROOT));
    expect(result.errors).toHaveLength(1);
  });

  it('formata tamanhos de arquivo e rótulos de classificação', () => {
    expect(formatFileSize(300)).toBe('0.3 KB');
    expect(formatFileSize(1434)).toBe('1.4 KB');
    expect(formatFileSize(2 * 1024 * 1024)).toBe('2.0 MB');
    expect(roleLabel('attestation')).toBe('Atestação');
    expect(roleLabel('trust-root')).toBe('Raiz de confiança');
    expect(roleLabel('bundle')).toBe('Atestação + Raiz de confiança');
    expect(classifyParsedJson(42, '42')).toEqual({ kind: 'unknown' });
  });
});
