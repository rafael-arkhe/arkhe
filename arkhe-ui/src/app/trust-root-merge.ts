/**
 * Pure helper utilities for updating trust root JSON arrays during inline
 * untrusted-signer recovery.
 *
 * Security guardrail:
 * - Never reimplements hex decoding or ML-DSA-65 / Ed25519 key length
 *   validation in TypeScript. Callers MUST validate the returned JSON string
 *   via `wasm.api.validateTrustRoot` (`TrustRoot::parse`) before persisting.
 */

export type TrustRootMergeErrorCode = 'empty_signer_key' | 'invalid_json' | 'not_string_array';

export type AppendSignerKeyResult =
  | {
      ok: true;
      trustRootJson: string;
      alreadyPresent: boolean;
      keyCount: number;
    }
  | {
      ok: false;
      errorCode: TrustRootMergeErrorCode;
      error: string;
    };

/**
 * Appends `signerPublicKey` to an existing trust root JSON array,
 * deduplicating existing entries (case-insensitive on trimmed strings) while
 * preserving existing key order and formatting.
 */
export function appendSignerKeyToTrustRootJson(
  existingTrustRootJson: string,
  signerPublicKey: string,
): AppendSignerKeyResult {
  const candidate = signerPublicKey.trim();
  if (candidate.length === 0) {
    return {
      ok: false,
      errorCode: 'empty_signer_key',
      error: 'A chave pública do signatário está vazia.',
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(existingTrustRootJson);
  } catch {
    return {
      ok: false,
      errorCode: 'invalid_json',
      error: 'JSON da raiz de confiança inválido.',
    };
  }

  if (!Array.isArray(parsed) || !parsed.every((item) => typeof item === 'string')) {
    return {
      ok: false,
      errorCode: 'not_string_array',
      error:
        'O JSON da raiz de confiança deve ser uma lista de chaves públicas em formato de texto.',
    };
  }

  const seen = new Set<string>();
  const deduplicated: string[] = [];
  for (const entry of parsed) {
    const trimmed = entry.trim();
    const normalized = trimmed.toLowerCase();
    if (seen.has(normalized)) continue;
    seen.add(normalized);
    deduplicated.push(trimmed);
  }

  const normalizedCandidate = candidate.toLowerCase();
  const alreadyPresent = seen.has(normalizedCandidate);
  if (!alreadyPresent) {
    deduplicated.push(candidate);
  }

  return {
    ok: true,
    trustRootJson: JSON.stringify(deduplicated),
    alreadyPresent,
    keyCount: deduplicated.length,
  };
}

/**
 * Formats a compact prefix of a BLAKE3 signer fingerprint for profile names.
 */
export function shortSignerFingerprint(fingerprint: string | null | undefined): string {
  const trimmed = fingerprint?.trim() ?? '';
  if (trimmed.length === 0) return 'signer';
  return trimmed.length <= 8 ? trimmed : trimmed.slice(0, 8);
}
