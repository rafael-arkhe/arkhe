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

  it('rejects empty signer public key', () => {
    const result = appendSignerKeyToTrustRootJson('[]', '   ');
    expect(result.ok).toBe(false);
  });

  it('rejects malformed trust root JSON or non-string-array payloads', () => {
    expect(appendSignerKeyToTrustRootJson('{invalid', 'aaaa').ok).toBe(false);
    expect(appendSignerKeyToTrustRootJson('{"keys":[]}', 'aaaa').ok).toBe(false);
    expect(appendSignerKeyToTrustRootJson('[123]', 'aaaa').ok).toBe(false);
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
