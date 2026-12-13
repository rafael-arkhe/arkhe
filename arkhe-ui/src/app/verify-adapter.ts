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
  verify_ovb_bundle_with_locale,
  verify_ovb_bundle_with_trust_root,
} from '../../../safe-core-monorepo/crates/arkhe-verify-wasm/pkg-web/arkhe_verify_wasm.js';
import {
  type AttestationReport,
  type OvbVerificationReport,
  parseOvbReport,
  parseReport,
  parseTrustRootValidation,
  type TrustRootValidation,
  type VerifyWorkerRequest,
  type VerifyWorkerResponse,
} from './verify-protocol';

export {
  type AttestationReport,
  classifyOvbFailure,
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
} from './verify-protocol';

/** O que o verificador síncrono (`initVerifyFromBytes`, testes Node) expõe. */
export interface SyncVerifyApi {
  /** Confere uma atestação JSON legada contra um trust root de forma síncrona. */
  verifyAttestation(attestationJson: string, trustRootJson: string): AttestationReport;

  /** Valida um trust root JSON através de `TrustRoot::parse` no módulo WASM. */
  validateTrustRoot(trustRootJson: string): TrustRootValidation;

  /** Verifica um pacote `.ovb` (ZIP v2) através das 10 fases canónicas. */
  verifyOvbBundle(
    bundleBytes: Uint8Array,
    trustRootJson?: string,
    locale?: string,
  ): OvbVerificationReport;

  /** Altera deterministicamente 1 byte no recibo indicado de um pacote `.ovb`. */
  tamperOvbReceiptByte(bundleBytes: Uint8Array, receiptIndex: number): Uint8Array;
}

/** O que a app pode pedir ao verificador (executa num Web Worker dedicado). */
export interface VerifyApi {
  /** Confere uma atestação JSON legada fora da thread principal. */
  verifyAttestation(attestationJson: string, trustRootJson: string): Promise<AttestationReport>;

  /** Verifica um pacote `.ovb` (ZIP v2) fora da thread principal. */
  verifyOvbBundle(
    bundleBytes: Uint8Array,
    trustRootJson?: string,
    locale?: string,
  ): Promise<OvbVerificationReport>;

  /** Altera 1 byte num recibo `.ovb` em memória fora da thread principal. */
  tamperOvbReceiptByte(bundleBytes: Uint8Array, receiptIndex: number): Promise<Uint8Array>;

  /** Valida um trust root JSON fora da thread principal. */
  validateTrustRoot(trustRootJson: string): Promise<TrustRootValidation>;

  /**
   * Termina o Web Worker subjacente e rejeita quaisquer pedidos ainda em voo.
   * Idempotente: chamadas adicionais não têm efeito.
   */
  dispose(): void;
}

/** Interface mínima de Worker consumida por `createWorkerVerifyApi` (facilita testes). */
export interface WorkerLike {
  postMessage(message: VerifyWorkerRequest): void;
  terminate(): void;
  addEventListener(
    type: 'message',
    listener: (event: MessageEvent<VerifyWorkerResponse>) => void,
  ): void;
  addEventListener(type: 'error', listener: (event: ErrorEvent) => void): void;
  addEventListener(type: 'messageerror', listener: (event: MessageEvent) => void): void;
  removeEventListener(
    type: 'message',
    listener: (event: MessageEvent<VerifyWorkerResponse>) => void,
  ): void;
  removeEventListener(type: 'error', listener: (event: ErrorEvent) => void): void;
  removeEventListener(type: 'messageerror', listener: (event: MessageEvent) => void): void;
}

function syncApi(): SyncVerifyApi {
  return {
    verifyAttestation: (attestationJson, trustRootJson) =>
      parseReport(verify_attestation(attestationJson, trustRootJson)),
    validateTrustRoot: (trustRootJson) =>
      parseTrustRootValidation(validate_trust_root(trustRootJson)),
    verifyOvbBundle: (bundleBytes, trustRootJson, locale) => {
      const trimmed = trustRootJson?.trim() ?? '';
      const trimmedLocale = locale?.trim() ?? '';
      if (trimmedLocale.length > 0 && typeof verify_ovb_bundle_with_locale === 'function') {
        return parseOvbReport(verify_ovb_bundle_with_locale(bundleBytes, trimmed, trimmedLocale));
      }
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

type PendingRequest =
  | {
      kind: 'attestation';
      resolve: (report: AttestationReport) => void;
      reject: (error: Error) => void;
    }
  | {
      kind: 'ovb';
      resolve: (report: OvbVerificationReport) => void;
      reject: (error: Error) => void;
    }
  | {
      kind: 'tamper';
      resolve: (bytes: Uint8Array) => void;
      reject: (error: Error) => void;
    }
  | {
      kind: 'trust-root';
      resolve: (validation: TrustRootValidation) => void;
      reject: (error: Error) => void;
    };

/**
 * Envolve um Web Worker já instanciado no protocolo tipado de `VerifyApi`.
 */
export function createWorkerVerifyApi(
  worker: WorkerLike,
  onDispose?: () => void,
): Promise<VerifyApi> {
  return new Promise<VerifyApi>((resolveInit, rejectInit) => {
    let settledInit = false;
    let disposed = false;
    let nextRequestId = 1;
    const pending = new Map<number, PendingRequest>();

    const cleanup = () => {
      worker.removeEventListener('message', onMessage);
      worker.removeEventListener('error', onError);
      worker.removeEventListener('messageerror', onMessageError);
      worker.terminate();
      onDispose?.();
    };

    const failAllPending = (reason: Error) => {
      for (const entry of pending.values()) {
        entry.reject(reason);
      }
      pending.clear();
    };

    const dispose = () => {
      if (disposed) return;
      disposed = true;
      failAllPending(new Error('Verificação cancelada: o verificador WASM foi encerrado.'));
      cleanup();
    };

    const handleFatalError = (message: string) => {
      const error = new Error(message);
      if (!settledInit) {
        settledInit = true;
        disposed = true;
        cleanup();
        rejectInit(error);
        return;
      }
      if (!disposed) {
        disposed = true;
        failAllPending(error);
        cleanup();
      }
    };

    const sendRequest = <T>(
      makeEntry: (resolve: (value: T) => void, reject: (error: Error) => void) => PendingRequest,
      makeMessage: (id: number) => VerifyWorkerRequest,
    ): Promise<T> => {
      if (disposed) {
        return Promise.reject(new Error('O verificador WASM foi encerrado.'));
      }
      const id = nextRequestId++;
      return new Promise<T>((resolve, reject) => {
        pending.set(id, makeEntry(resolve, reject));
        try {
          worker.postMessage(makeMessage(id));
        } catch (error: unknown) {
          pending.delete(id);
          reject(error instanceof Error ? error : new Error(String(error)));
        }
      });
    };

    const onMessage = (event: MessageEvent<VerifyWorkerResponse>) => {
      const data = event.data;
      if (!settledInit) {
        if (data.type === 'ready') {
          settledInit = true;
          resolveInit({
            verifyAttestation: (attestationJson, trustRootJson) =>
              sendRequest<AttestationReport>(
                (resolve, reject) => ({ kind: 'attestation', resolve, reject }),
                (id) => ({ type: 'verify', id, attestationJson, trustRootJson }),
              ),
            verifyOvbBundle: (bundleBytes, trustRootJson, locale) =>
              sendRequest<OvbVerificationReport>(
                (resolve, reject) => ({ kind: 'ovb', resolve, reject }),
                (id) => ({
                  type: 'verify-ovb',
                  id,
                  bundleBytes,
                  ...(trustRootJson !== undefined ? { trustRootJson } : {}),
                  ...(locale !== undefined ? { locale } : {}),
                }),
              ),
            tamperOvbReceiptByte: (bundleBytes, receiptIndex) =>
              sendRequest<Uint8Array>(
                (resolve, reject) => ({ kind: 'tamper', resolve, reject }),
                (id) => ({ type: 'tamper-ovb', id, bundleBytes, receiptIndex }),
              ),
            validateTrustRoot: (trustRootJson) =>
              sendRequest<TrustRootValidation>(
                (resolve, reject) => ({ kind: 'trust-root', resolve, reject }),
                (id) => ({ type: 'validate-trust-root', id, trustRootJson }),
              ),
            dispose,
          });
          return;
        }
        if (data.type === 'init-error') {
          handleFatalError(data.message || 'Falha ao inicializar o verificador WASM no worker.');
        }
        return;
      }

      if (data.type === 'result') {
        const entry = pending.get(data.id);
        if (entry && entry.kind === 'attestation') {
          pending.delete(data.id);
          entry.resolve(data.report);
        }
        return;
      }

      if (data.type === 'ovb-result') {
        const entry = pending.get(data.id);
        if (entry && entry.kind === 'ovb') {
          pending.delete(data.id);
          entry.resolve(data.report);
        }
        return;
      }

      if (data.type === 'tamper-result') {
        const entry = pending.get(data.id);
        if (entry && entry.kind === 'tamper') {
          pending.delete(data.id);
          entry.resolve(data.bundleBytes);
        }
        return;
      }

      if (data.type === 'trust-root-result') {
        const entry = pending.get(data.id);
        if (entry && entry.kind === 'trust-root') {
          pending.delete(data.id);
          entry.resolve(data.validation);
        }
        return;
      }

      if (data.type === 'error') {
        const entry = pending.get(data.id);
        if (entry) {
          pending.delete(data.id);
          entry.reject(new Error(data.message));
        }
      }
    };

    const onError = (event: ErrorEvent) => {
      const message =
        typeof event.message === 'string' && event.message.trim() !== ''
          ? event.message
          : 'Erro inesperado no Web Worker de verificação WASM.';
      handleFatalError(message);
    };

    const onMessageError = () => {
      handleFatalError('Falha ao desserializar mensagem do Web Worker de verificação WASM.');
    };

    worker.addEventListener('message', onMessage);
    worker.addEventListener('error', onError);
    worker.addEventListener('messageerror', onMessageError);

    try {
      worker.postMessage({ type: 'init' });
    } catch (error: unknown) {
      handleFatalError(error instanceof Error ? error.message : String(error));
    }
  });
}

let pendingVerify: Promise<VerifyApi> | null = null;

/**
 * Inicializa o verificador pelo caminho do navegador num Web Worker dedicado.
 */
export function loadVerify(): Promise<VerifyApi> {
  if (pendingVerify === null) {
    const promise = (async () => {
      if (typeof Worker === 'undefined') {
        throw new Error(
          'Web Workers não estão disponíveis neste ambiente; não é possível inicializar o verificador WASM.',
        );
      }
      const worker = new Worker(new URL('./verify-worker.ts', import.meta.url), {
        type: 'module',
      });
      return createWorkerVerifyApi(worker, () => {
        if (pendingVerify === promise) {
          pendingVerify = null;
        }
      });
    })().catch((error: unknown) => {
      if (pendingVerify === promise) {
        pendingVerify = null;
      }
      throw error;
    });
    pendingVerify = promise;
  }
  return pendingVerify;
}
