import { describe, expect, it } from 'vitest';

import { appendSignerKeyToTrustRootJson, shortSignerFingerprint } from './trust-root-merge';

describe('appendSignerKeyToTrustRootJson', () => {
  it('appends a new signer key to an existing JSON array', () => {
    const existing = JSON.stringify(['aaaa', 'bbbb']);
    const result = appendSignerKeyToTrustRootJson(existing, 'cccc');
    expect(result).toEqual({
      ok: true,
      trustRootJson: JSON.stringify(['aaaa', 'bbbb', 'cccc']),
      alreadyPresent: false,
      keyCount: 3,
    });
  });

  it('appends to an empty trust root JSON array', () => {
    const result = appendSignerKeyToTrustRootJson('[]', 'deadbeef');
    expect(result).toEqual({
      ok: true,
      trustRootJson: JSON.stringify(['deadbeef']),
      alreadyPresent: false,
      keyCount: 1,
    });
  });

  it('deduplicates when the signer key is already present (exact or case-insensitive)', () => {
    const existing = JSON.stringify(['aaBBcc', '112233']);
    const result = appendSignerKeyToTrustRootJson(existing, '  AABBCC  ');
    expect(result).toEqual({
      ok: true,
      trustRootJson: JSON.stringify(['aaBBcc', '112233']),
      alreadyPresent: true,
      keyCount: 2,
    });
  });

  it('deduplicates pre-existing duplicate keys in the source array', () => {
    const existing = JSON.stringify(['aaaa', 'AAAA', 'bbbb']);
    const result = appendSignerKeyToTrustRootJson(existing, 'cccc');
    expect(result).toEqual({
      ok: true,
      trustRootJson: JSON.stringify(['aaaa', 'bbbb', 'cccc']),
      alreadyPresent: false,
      keyCount: 3,
    });
  });

  it('rejects empty signer public key with typed errorCode and pt-BR fallback', () => {
    const result = appendSignerKeyToTrustRootJson('[]', '   ');
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.errorCode).toBe('empty_signer_key');
      expect(result.error).toBe('A chave pública do signatário está vazia.');
      expect(result.error).not.toContain('Signer public key is empty.');
    }
  });

  it('rejects malformed trust root JSON or non-string-array payloads with typed errorCode and pt-BR fallback', () => {
    const invalidJson = appendSignerKeyToTrustRootJson('{invalid', 'aaaa');
    expect(invalidJson.ok).toBe(false);
    if (!invalidJson.ok) {
      expect(invalidJson.errorCode).toBe('invalid_json');
      expect(invalidJson.error).toBe('JSON da raiz de confiança inválido.');
      expect(invalidJson.error).not.toContain('Invalid trust root JSON.');
    }

    const objectPayload = appendSignerKeyToTrustRootJson('{"keys":[]}', 'aaaa');
    expect(objectPayload.ok).toBe(false);
    if (!objectPayload.ok) {
      expect(objectPayload.errorCode).toBe('not_string_array');
      expect(objectPayload.error).toContain('raiz de confiança');
      expect(objectPayload.error).not.toContain('Trust root JSON must be an array');
    }

    const nonStringItems = appendSignerKeyToTrustRootJson('[123]', 'aaaa');
    expect(nonStringItems.ok).toBe(false);
    if (!nonStringItems.ok) {
      expect(nonStringItems.errorCode).toBe('not_string_array');
      expect(nonStringItems.error).toContain('raiz de confiança');
      expect(nonStringItems.error).not.toContain('Trust root JSON must be an array');
    }
  });
});

describe('shortSignerFingerprint', () => {
  it('returns the first 8 characters for full BLAKE3 fingerprints', () => {
    expect(shortSignerFingerprint('0123456789abcdef0123456789abcdef')).toBe('01234567');
  });

  it('returns fallback label when empty or null', () => {
    expect(shortSignerFingerprint(null)).toBe('signer');
    expect(shortSignerFingerprint('   ')).toBe('signer');
  });
});
