/**
 * A fronteira com o WASM — juntamente com [`verify-worker.ts`](./verify-worker.ts),
 * os únicos dois módulos da app que sabem que existe um WebAssembly
 * (`crates/arkhe-verify-wasm`, alvo `web`) e onde ele vive no disco. O resto da
 * app fala só com `VerifyApi`.
 *
 * Em runtime de navegador/Tauri (`loadVerify`), a inicialização e toda a
 * verificação criptográfica (`.ovb` com ML-DSA-65/BLAKE3/CBOR/MMR e atestações
 * JSON legadas) correm num Web Worker dedicado (`verify-worker.ts`) para manter
 * a thread principal da UI desbloqueada.
 */
import {
  initSync,
  tamper_ovb_receipt_byte,
  validate_trust_root,
  verify_attestation,
  verify_ovb_bundle,
  verify_ovb_bundle_with_trust_root,
} from '../../../safe-core-monorepo/crates/arkhe-verify-wasm/pkg-web/arkhe_verify_wasm.js';
import {
  type AttestationReport,
  type OvbVerificationReport,
  parseOvbReport,
  parseReport,
  parseTrustRootValidation,
  type TrustRootValidation,
} from './verify-protocol';

export {
  type AttestationReport,
  classifyOvbFailure,
  DEFAULT_VERIFY_TIMEOUT_MS,
  type OvbCheckReport,
  type OvbFailureKind,
  type OvbMetadata,
  type OvbPhaseKey,
  type OvbPhaseReport,
  type OvbReceiptSummary,
  type OvbVerdictKind,
  type OvbVerificationReport,
  parseOvbReport,
  parseReport,
  parseTrustRootValidation,
  type TrustRootValidation,
  VerifyWorkerError,
  type VerifyWorkerErrorCode,
} from './verify-protocol';
export {
  createWorkerVerifyApi,
  DEFAULT_WORKER_CRASH_WINDOW_MS,
  DEFAULT_WORKER_MAX_CRASHES,
  loadVerify,
  type VerifyApi,
  type VerifyRequestOptions,
  type VerifyWorkerLifecycleEvent,
  type VerifyWorkerLifecycleListener,
  type WorkerFactory,
  type WorkerLike,
  type WorkerSupervisorOptions,
} from './verify-worker-supervisor';

/** O que o verificador síncrono (`initVerifyFromBytes`, testes Node) expõe. */
export interface SyncVerifyApi {
  /** Confere uma atestação JSON legada contra um trust root de forma síncrona. */
  verifyAttestation(attestationJson: string, trustRootJson: string): AttestationReport;

  /** Valida um trust root JSON através de `TrustRoot::parse` no módulo WASM. */
  validateTrustRoot(trustRootJson: string): TrustRootValidation;

  /** Verifica um pacote `.ovb` (ZIP v2) através das 10 fases canônicas. */
  verifyOvbBundle(bundleBytes: Uint8Array, trustRootJson?: string): OvbVerificationReport;

  /** Altera deterministicamente 1 byte no recibo indicado de um pacote `.ovb`. */
  tamperOvbReceiptByte(bundleBytes: Uint8Array, receiptIndex: number): Uint8Array;
}

function syncApi(): SyncVerifyApi {
  return {
    verifyAttestation: (attestationJson, trustRootJson) =>
      parseReport(verify_attestation(attestationJson, trustRootJson)),
    validateTrustRoot: (trustRootJson) =>
      parseTrustRootValidation(validate_trust_root(trustRootJson)),
    verifyOvbBundle: (bundleBytes, trustRootJson) => {
      const trimmed = trustRootJson?.trim() ?? '';
      return parseOvbReport(
        trimmed.length > 0
          ? verify_ovb_bundle_with_trust_root(bundleBytes, trimmed)
          : verify_ovb_bundle(bundleBytes),
      );
    },
    tamperOvbReceiptByte: (bundleBytes, receiptIndex) =>
      tamper_ovb_receipt_byte(bundleBytes, receiptIndex),
  };
}

/**
 * Inicializa o verificador a partir dos bytes do módulo (síncrono, para testes Node).
 */
export function initVerifyFromBytes(bytes: BufferSource | WebAssembly.Module): SyncVerifyApi {
  initSync({ module: bytes });
  return syncApi();
}
