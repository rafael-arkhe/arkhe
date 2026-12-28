/**
 * Registro centralizado de links de documentação e solução de problemas da UI Arkhe.
 *
 * Todas as URLs são ancoradas na URL canônica do repositório (paridade com
 * `informationUri` em `ovb-export.ts`), apontando para `docs/INDEX.md`,
 * `docs/TROUBLESHOOTING.md` e `docs/specs/ovb-spec.md`, com fallback seguro
 * para códigos desconhecidos ou futuros.
 */
import type { ErrorCategory } from './error-mapper';

export const ARKHE_REPO_URL = 'https://github.com/rafael-arkhe/arkhe';

export const DOCS_URLS = {
  index: `${ARKHE_REPO_URL}/blob/main/docs/INDEX.md`,
  troubleshooting: `${ARKHE_REPO_URL}/blob/main/docs/TROUBLESHOOTING.md`,
  ovbSpec: `${ARKHE_REPO_URL}/blob/main/docs/specs/ovb-spec.md`,
  usfStudioContract: `${ARKHE_REPO_URL}/blob/main/governance/usf-p7-contract.v1.json`,
} as const;

export const ERROR_CATEGORY_DOCS_URLS: Readonly<Record<ErrorCategory, string>> = {
  // WASM runtime loading
  'wasm-fetch-failed': `${DOCS_URLS.troubleshooting}#wasm-fetch-failed`,
  'wasm-unsupported': `${DOCS_URLS.troubleshooting}#wasm-unsupported`,
  'wasm-unknown': `${DOCS_URLS.troubleshooting}#wasm-troubleshooting`,

  // Legacy JSON attestation verification
  'verify-malformed-json': `${DOCS_URLS.troubleshooting}#verify-malformed-json`,
  'verify-sha256-mismatch': `${DOCS_URLS.troubleshooting}#verify-sha256-mismatch`,
  'verify-invalid-signature': `${DOCS_URLS.troubleshooting}#verify-invalid-signature`,
  'verify-invalid-inclusion': `${DOCS_URLS.troubleshooting}#verify-invalid-inclusion`,
  'verify-insufficient-quorum': `${DOCS_URLS.troubleshooting}#verify-insufficient-quorum`,
  'verify-unknown': `${DOCS_URLS.troubleshooting}#verify-troubleshooting`,

  // OVB bundle verification
  'ovb-file-empty': `${DOCS_URLS.ovbSpec}#i-ovb-01`,
  'ovb-file-too-large': `${DOCS_URLS.ovbSpec}#i-ovb-01`,
  'ovb-invalid-archive': `${DOCS_URLS.ovbSpec}#i-ovb-01`,
  'ovb-read-failed': `${DOCS_URLS.ovbSpec}#i-ovb-01`,
  'ovb-tamper-failed': `${DOCS_URLS.ovbSpec}#i-ovb-06`,
  'ovb-worker-crash': `${DOCS_URLS.ovbSpec}#i-ovb-07`,
  'ovb-worker-timeout': `${DOCS_URLS.ovbSpec}#i-ovb-07`,
  'ovb-cancelled': `${DOCS_URLS.ovbSpec}#i-ovb-14`,
  'ovb-unknown': `${DOCS_URLS.ovbSpec}#i-ovb-14`,

  // GGUF desktop inspection
  'gguf-file-not-found': `${DOCS_URLS.troubleshooting}#gguf-file-not-found`,
  'gguf-permission-denied': `${DOCS_URLS.troubleshooting}#gguf-permission-denied`,
  'gguf-not-regular-file': `${DOCS_URLS.troubleshooting}#gguf-not-regular-file`,
  'gguf-file-too-large': `${DOCS_URLS.troubleshooting}#gguf-file-too-large`,
  'gguf-invalid-trust-root': `${DOCS_URLS.troubleshooting}#gguf-invalid-trust-root`,
  'gguf-invalid-header': `${DOCS_URLS.troubleshooting}#gguf-invalid-header`,
  'gguf-unexpected-shape': `${DOCS_URLS.troubleshooting}#gguf-unexpected-shape`,
  'gguf-unknown': `${DOCS_URLS.troubleshooting}#gguf-troubleshooting`,

  // Desktop updater
  'updater-network-timeout': `${DOCS_URLS.troubleshooting}#updater-network-timeout`,
  'updater-unsupported-platform': `${DOCS_URLS.troubleshooting}#updater-unsupported-platform`,
  'updater-invalid-manifest': `${DOCS_URLS.troubleshooting}#updater-invalid-manifest`,
  'updater-unexpected-shape': `${DOCS_URLS.troubleshooting}#updater-unexpected-shape`,
  'updater-unknown': `${DOCS_URLS.troubleshooting}#updater-troubleshooting`,
};

export const OVB_DIAGNOSTIC_DOCS_URLS: Readonly<Record<string, string>> = {
  // I-OVB-01: Estrutura de contêiner ZIP determinística e limites de descompressão
  OVB_INVALID_ZIP: `${DOCS_URLS.ovbSpec}#i-ovb-01`,
  OVB_ARCHIVE_SIZE_OUT_OF_BOUNDS: `${DOCS_URLS.ovbSpec}#i-ovb-01`,
  OVB_ENTRY_COUNT_OUT_OF_BOUNDS: `${DOCS_URLS.ovbSpec}#i-ovb-01`,
  OVB_ZIP_ENTRY_READ_FAILED: `${DOCS_URLS.ovbSpec}#i-ovb-01`,
  OVB_UNSAFE_ARCHIVE_PATH: `${DOCS_URLS.ovbSpec}#i-ovb-01`,
  OVB_DUPLICATE_ARCHIVE_ENTRY: `${DOCS_URLS.ovbSpec}#i-ovb-01`,
  OVB_ENTRY_DECOMPRESS_FAILED: `${DOCS_URLS.ovbSpec}#i-ovb-01`,
  OVB_ENTRY_TOO_LARGE: `${DOCS_URLS.ovbSpec}#i-ovb-01`,
  OVB_TOTAL_UNCOMPRESSED_TOO_LARGE: `${DOCS_URLS.ovbSpec}#i-ovb-01`,
  OVB_ZIP_UNAVAILABLE: `${DOCS_URLS.ovbSpec}#i-ovb-01`,
  OVB_MISSING_REQUIRED_ENTRIES: `${DOCS_URLS.ovbSpec}#i-ovb-01`,

  // I-OVB-02 / I-OVB-08: Manifesto, schema e raiz de confiança do pacote
  OVB_MANIFEST_SIZE_INVALID: `${DOCS_URLS.ovbSpec}#i-ovb-02`,
  OVB_MANIFEST_CBOR_INVALID: `${DOCS_URLS.ovbSpec}#i-ovb-02`,
  OVB_MANIFEST_MISSING: `${DOCS_URLS.ovbSpec}#i-ovb-08`,
  OVB_MANIFEST_FIELD_MISSING: `${DOCS_URLS.ovbSpec}#i-ovb-02`,
  OVB_UNSUPPORTED_MANIFEST_VERSION: `${DOCS_URLS.ovbSpec}#i-ovb-02`,
  OVB_MANIFEST_FIELD_INVALID: `${DOCS_URLS.ovbSpec}#i-ovb-02`,
  OVB_MANIFEST_FILES_KEY_INVALID: `${DOCS_URLS.ovbSpec}#i-ovb-02`,
  OVB_MANIFEST_FILE_DIGEST_INVALID: `${DOCS_URLS.ovbSpec}#i-ovb-03`,
  OVB_MANIFEST_MMR_PEAK_INVALID: `${DOCS_URLS.ovbSpec}#i-ovb-05`,
  OVB_MANIFEST_DECODE_UNAVAILABLE: `${DOCS_URLS.ovbSpec}#i-ovb-02`,
  OVB_MANIFEST_FILES_MISSING_IN_ZIP: `${DOCS_URLS.ovbSpec}#i-ovb-03`,
  OVB_MANIFEST_UNAVAILABLE: `${DOCS_URLS.ovbSpec}#i-ovb-08`,

  // I-OVB-04: Assinaturas pós-quânticas ML-DSA-65
  OVB_ALGORITHM_NOT_MLDSA65: `${DOCS_URLS.ovbSpec}#i-ovb-04`,
  OVB_INVALID_PUBLIC_KEY: `${DOCS_URLS.ovbSpec}#i-ovb-04`,
  OVB_INVALID_SIGNATURE_LENGTH: `${DOCS_URLS.ovbSpec}#i-ovb-04`,
  OVB_MANIFEST_SIGNING_PAYLOAD_UNAVAILABLE: `${DOCS_URLS.ovbSpec}#i-ovb-04`,
  OVB_MANIFEST_SIGNATURE_INVALID: `${DOCS_URLS.ovbSpec}#i-ovb-04`,
  OVB_UNTRUSTED_SIGNER: `${DOCS_URLS.ovbSpec}#i-ovb-04`,
  OVB_NO_TRUST_ROOT: `${DOCS_URLS.ovbSpec}#i-ovb-04`,

  // I-OVB-09: bundleId BLAKE3
  OVB_BUNDLE_ID_UNAVAILABLE: `${DOCS_URLS.ovbSpec}#i-ovb-09`,
  OVB_BUNDLE_ID_MISMATCH: `${DOCS_URLS.ovbSpec}#i-ovb-09`,

  // I-OVB-03 / I-OVB-06: Integridade byte a byte e detecção de adulteração
  OVB_FILE_UNDECLARED_IN_MANIFEST: `${DOCS_URLS.ovbSpec}#i-ovb-03`,
  OVB_FILE_MISSING_IN_ZIP: `${DOCS_URLS.ovbSpec}#i-ovb-03`,
  OVB_DIGEST_MISMATCH: `${DOCS_URLS.ovbSpec}#i-ovb-03`,
  OVB_NO_VALID_RECEIPTS: `${DOCS_URLS.ovbSpec}#i-ovb-05`,
  OVB_NO_RECEIPTS_TO_VALIDATE: `${DOCS_URLS.ovbSpec}#i-ovb-05`,
  OVB_UNDECLARED_FILES: `${DOCS_URLS.ovbSpec}#i-ovb-03`,
  OVB_FILE_INTEGRITY_FAILED: `${DOCS_URLS.ovbSpec}#i-ovb-03`,

  // I-OVB-11: Artefato WASM fixado externamente
  OVB_WASM_HEADER_INVALID: `${DOCS_URLS.ovbSpec}#i-ovb-11`,
  OVB_WASM_DIGEST_MISMATCH: `${DOCS_URLS.ovbSpec}#i-ovb-11`,

  // I-OVB-12: Política validada antes das verificações condicionais
  OVB_POLICY_CBOR_INVALID: `${DOCS_URLS.ovbSpec}#i-ovb-12`,
  OVB_POLICY_MISSING: `${DOCS_URLS.ovbSpec}#i-ovb-12`,
  OVB_POLICY_RULES_MISSING: `${DOCS_URLS.ovbSpec}#i-ovb-12`,
  OVB_POLICY_DIGEST_MISMATCH: `${DOCS_URLS.ovbSpec}#i-ovb-12`,
  OVB_POLICY_VIOLATION: `${DOCS_URLS.ovbSpec}#i-ovb-12`,

  // I-OVB-05 / I-OVB-06: Recibos AFiR e consistência MMR
  OVB_NO_AFIR_RECEIPTS: `${DOCS_URLS.ovbSpec}#i-ovb-05`,
  OVB_RECEIPT_FIELD_MISSING: `${DOCS_URLS.ovbSpec}#i-ovb-05`,
  OVB_RECEIPT_PUBKEY_UNAVAILABLE: `${DOCS_URLS.ovbSpec}#i-ovb-04`,
  OVB_RECEIPT_TAMPERED: `${DOCS_URLS.ovbSpec}#i-ovb-06`,
  OVB_RECEIPT_DIGEST_MISMATCH: `${DOCS_URLS.ovbSpec}#i-ovb-03`,
  OVB_RECEIPT_CBOR_INVALID: `${DOCS_URLS.ovbSpec}#i-ovb-05`,
  OVB_MMR_LEAF_COUNT_MISMATCH: `${DOCS_URLS.ovbSpec}#i-ovb-05`,
  OVB_MMR_NO_LEAVES: `${DOCS_URLS.ovbSpec}#i-ovb-05`,
  OVB_MMR_PEAKS_MISMATCH: `${DOCS_URLS.ovbSpec}#i-ovb-05`,
  OVB_MMR_ROOT_MISMATCH: `${DOCS_URLS.ovbSpec}#i-ovb-05`,

  // I-OVB-14: Decisão fail-closed
  OVB_PRIOR_PHASES_FAILED: `${DOCS_URLS.ovbSpec}#i-ovb-14`,
  OVB_BUNDLE_REJECTED: `${DOCS_URLS.ovbSpec}#i-ovb-14`,
};

/**
 * Resolve a URL de documentação para uma categoria de erro mapeada.
 * Retorna `DOCS_URLS.index` como fallback seguro para categorias ausentes ou desconhecidas.
 */
export function getErrorDocsUrl(category?: ErrorCategory | string | null): string {
  if (category && Object.hasOwn(ERROR_CATEGORY_DOCS_URLS, category)) {
    return ERROR_CATEGORY_DOCS_URLS[category as ErrorCategory];
  }
  return DOCS_URLS.index;
}

/**
 * Resolve a URL de documentação para um código de diagnóstico `OVB_*`.
 *
 * Códigos conhecidos apontam para a âncora de invariante correspondente em
 * `docs/specs/ovb-spec.md`. Códigos `OVB_*` desconhecidos ou futuros fazem
 * fallback para a URL raiz da especificação OVB (sem âncora quebrada), e
 * entradas vazias ou não-OVB fazem fallback para `docs/INDEX.md`.
 */
export function getOvbDiagnosticDocsUrl(code?: string | null): string {
  const normalized = code?.trim();
  if (!normalized) {
    return DOCS_URLS.index;
  }
  if (Object.hasOwn(OVB_DIAGNOSTIC_DOCS_URLS, normalized)) {
    return OVB_DIAGNOSTIC_DOCS_URLS[normalized];
  }
  if (normalized.startsWith('OVB_')) {
    return DOCS_URLS.ovbSpec;
  }
  return DOCS_URLS.index;
}
