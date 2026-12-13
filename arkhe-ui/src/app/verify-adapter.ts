/**
 * A fronteira com o WASM — juntamente com [`verify-worker.ts`](./verify-worker.ts),
 * os únicos dois módulos da app que sabem que existe um WebAssembly
 * (`crates/arkhe-verify-wasm`, alvo `web`) e onde ele vive no disco. O resto da
 * app fala só com `VerifyApi` e `VerifyWorkerPool`.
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
  verify_ovb_bundle_with_locale,
  verify_ovb_bundle_with_trust_root,
} from '@arkhe/verify-wasm';
import {
  type AttestationReport,
  DEFAULT_EPHEMERAL_TIMEOUT_MS,
  extractTransferableBuffers,
  type OvbVerificationReport,
  parseOvbReport,
  parseReport,
  parseTrustRootValidation,
  type TrustRootValidation,
  type VerifyWorkerRequest,
  type VerifyWorkerResponse,
} from './verify-protocol';
import type { VerifyCallOptions } from './verify-worker-pool';
import {
  loadVerify as loadSupervisedVerify,
  type VerifyApi,
  type WorkerLike,
} from './verify-worker-supervisor';

export {
  type AttestationReport,
  classifyOvbFailure,
  DEFAULT_EPHEMERAL_TIMEOUT_MS,
  DEFAULT_VERIFY_TIMEOUT_MS,
  extractTransferableBuffers,
  type OvbBundleInput,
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
  readOvbBundleBytes,
  type TrustRootValidation,
  VerifyWorkerError,
  type VerifyWorkerErrorCode,
} from './verify-protocol';
export {
  type BatchItemOutcome,
  type BatchRunOptions,
  type BatchRunSummary,
  type BatchSkipReason,
  type BatchWorkItem,
  clampWorkerPoolConcurrency,
  createVerifyWorkerPool,
  defaultWorkerPoolConcurrency,
  MAX_WORKER_POOL_SIZE,
  runBatchWithVerifier,
  type VerifyCallOptions,
  VerifyWorkerPool,
  type VerifyWorkerPoolOptions,
} from './verify-worker-pool';
export {
  createWorkerVerifyApi,
  DEFAULT_WORKER_CRASH_WINDOW_MS,
  DEFAULT_WORKER_MAX_CRASHES,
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

  /** Verifica um pacote `.ovb` (ZIP v2) através das 10 fases canónicas. */
  verifyOvbBundle(
    bundleBytes: Uint8Array,
    trustRootJson?: string,
    locale?: string,
  ): OvbVerificationReport;

  /** Altera deterministicamente 1 byte no recibo indicado de um pacote `.ovb`. */
  tamperOvbReceiptByte(bundleBytes: Uint8Array, receiptIndex: number): Uint8Array;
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
      return parseOvbReport(verify_ovb_bundle_with_trust_root(bundleBytes, trimmed));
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

export interface EphemeralVerifyApiOptions {
  /** Fábrica de Web Worker usada a cada chamada (permite injeção em testes). */
  createWorker?: () => WorkerLike;
  /** Tempo máximo padrão de parede por chamada (ms). Padrão: 15 000 ms. */
  defaultTimeoutMs?: number;
}

export interface LoadVerifyOptions {
  /**
   * - `'ephemeral'`: valida suporte a Web Worker e WebAssembly uma vez na
   *   inicialização e expõe uma fachada sem estado que cria e termina um
   *   worker dedicado por chamada.
   * - `'persistent'` (padrão): reutiliza um único worker dedicado memoizado.
   */
  mode?: 'ephemeral' | 'persistent';
  /** Tempo máximo padrão de parede por chamada no modo efêmero (ms). */
  defaultTimeoutMs?: number;
}

function createAbortError(
  message = '[ERR_WORKER_ABORTED] Verificação cancelada pelo usuário.',
): Error {
  const error = new Error(message);
  error.name = 'AbortError';
  return error;
}

function createDefaultModuleWorker(): WorkerLike {
  if (typeof Worker === 'undefined') {
    throw new Error(
      'Web Workers não estão disponíveis neste ambiente; não é possível inicializar o verificador WASM.',
    );
  }
  return new Worker(new URL('./verify-worker.ts', import.meta.url), {
    type: 'module',
  });
}

function assertVerifierRuntimeSupport(): void {
  if (typeof Worker === 'undefined') {
    throw new Error(
      'Web Workers não estão disponíveis neste ambiente; não é possível inicializar o verificador WASM.',
    );
  }
  if (typeof WebAssembly === 'undefined') {
    throw new Error(
      'WebAssembly não está disponível neste ambiente; não é possível inicializar o verificador WASM.',
    );
  }
}

/**
 * Cria uma fachada `VerifyApi` sem estado que isola cada operação num Web Worker
 * efêmero (uso único) com limite estrito de tempo de parede e suporte a
 * `AbortSignal`. O worker é sempre terminado em `finally`.
 */
export function createEphemeralVerifyApi(options: EphemeralVerifyApiOptions = {}): VerifyApi {
  const createWorker = options.createWorker ?? createDefaultModuleWorker;
  const defaultTimeoutMs = options.defaultTimeoutMs ?? DEFAULT_EPHEMERAL_TIMEOUT_MS;
  const activeControllers = new Set<AbortController>();
  let nextRequestId = 1;

  const runInEphemeralWorker = async <T>(
    expectedType: VerifyWorkerResponse['type'],
    extractResult: (response: VerifyWorkerResponse) => T | undefined,
    makeMessage: (id: number) => VerifyWorkerRequest,
    callOptions?: VerifyCallOptions,
  ): Promise<T> => {
    const externalSignal = callOptions?.signal;
    if (externalSignal?.aborted) {
      throw createAbortError();
    }

    const timeoutMs = callOptions?.timeoutMs ?? defaultTimeoutMs;
    const internalController = new AbortController();
    activeControllers.add(internalController);

    let worker: WorkerLike | null = null;
    let timerId: ReturnType<typeof setTimeout> | null = null;
    let onExternalAbort: (() => void) | null = null;
    let onMessage: ((event: MessageEvent<VerifyWorkerResponse>) => void) | null = null;
    let onError: ((event: ErrorEvent) => void) | null = null;
    let onMessageError: (() => void) | null = null;

    try {
      worker = createWorker();
      const activeWorker = worker;
      const requestId = nextRequestId++;

      return await new Promise<T>((resolve, reject) => {
        let settled = false;
        let ready = false;

        const finishResolve = (value: T) => {
          if (settled) return;
          settled = true;
          resolve(value);
        };

        const finishReject = (error: Error) => {
          if (settled) return;
          settled = true;
          reject(error);
        };

        const onInternalAbort = () => {
          finishReject(createAbortError());
        };
        internalController.signal.addEventListener('abort', onInternalAbort, { once: true });

        if (externalSignal) {
          onExternalAbort = () => {
            internalController.abort();
          };
          if (externalSignal.aborted) {
            internalController.abort();
            return;
          }
          externalSignal.addEventListener('abort', onExternalAbort, { once: true });
        }

        if (Number.isFinite(timeoutMs)) {
          const effectiveTimeoutMs = Math.max(0, timeoutMs);
          timerId = setTimeout(() => {
            finishReject(
              new Error(
                `[ERR_WORKER_TIMEOUT] Isolated verification worker exceeded the ${effectiveTimeoutMs}ms time limit.`,
              ),
            );
          }, effectiveTimeoutMs);
        }

        onMessage = (event: MessageEvent<VerifyWorkerResponse>) => {
          const data = event.data;
          if (!ready) {
            if (data.type === 'ready') {
              ready = true;
              try {
                const message = makeMessage(requestId);
                const transfer =
                  callOptions?.transfer === true &&
                  (message.type === 'verify-ovb' || message.type === 'tamper-ovb') &&
                  message.bundleBytes instanceof Uint8Array
                    ? extractTransferableBuffers(message.bundleBytes)
                    : [];
                if (transfer.length > 0) {
                  activeWorker.postMessage(message, transfer);
                } else {
                  activeWorker.postMessage(message);
                }
              } catch (error: unknown) {
                finishReject(
                  new Error(
                    `[ERR_WORKER_CRASH] ${error instanceof Error ? error.message : String(error)}`,
                  ),
                );
              }
              return;
            }
            if (data.type === 'init-error') {
              finishReject(
                new Error(
                  `[ERR_WORKER_CRASH] ${data.message || 'Falha ao inicializar o verificador WASM no worker.'}`,
                ),
              );
            }
            return;
          }

          if (data.type === 'error' && data.id === requestId) {
            finishReject(new Error(data.message));
            return;
          }

          if (data.type === expectedType && 'id' in data && data.id === requestId) {
            const value = extractResult(data);
            if (value !== undefined) {
              finishResolve(value);
            }
          }
        };

        onError = (event: ErrorEvent) => {
          const detail =
            typeof event.message === 'string' && event.message.trim() !== ''
              ? event.message
              : 'Erro inesperado no Web Worker de verificação WASM.';
          finishReject(new Error(`[ERR_WORKER_CRASH] ${detail}`));
        };

        onMessageError = () => {
          finishReject(
            new Error(
              '[ERR_WORKER_CRASH] Falha ao desserializar mensagem do Web Worker de verificação WASM.',
            ),
          );
        };

        activeWorker.addEventListener('message', onMessage);
        activeWorker.addEventListener('error', onError);
        activeWorker.addEventListener('messageerror', onMessageError);

        try {
          activeWorker.postMessage({ type: 'init' });
        } catch (error: unknown) {
          finishReject(
            new Error(
              `[ERR_WORKER_CRASH] ${error instanceof Error ? error.message : String(error)}`,
            ),
          );
        }
      });
    } finally {
      activeControllers.delete(internalController);
      if (timerId !== null) {
        clearTimeout(timerId);
      }
      if (externalSignal && onExternalAbort) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
      if (worker !== null) {
        if (onMessage) worker.removeEventListener('message', onMessage);
        if (onError) worker.removeEventListener('error', onError);
        if (onMessageError) worker.removeEventListener('messageerror', onMessageError);
        worker.terminate();
      }
    }
  };

  return {
    verifyAttestation: (attestationJson, trustRootJson, callOptions) =>
      runInEphemeralWorker<AttestationReport>(
        'result',
        (data) => (data.type === 'result' ? data.report : undefined),
        (id) => ({ type: 'verify', id, attestationJson, trustRootJson }),
        callOptions,
      ),
    verifyOvbBundle: (bundleBytes, trustRootJson, callOptionsOrLocale) => {
      const normalizedOptions: VerifyCallOptions | undefined =
        typeof callOptionsOrLocale === 'string'
          ? { locale: callOptionsOrLocale }
          : callOptionsOrLocale;
      const locale = normalizedOptions?.locale?.trim();
      return runInEphemeralWorker<OvbVerificationReport>(
        'ovb-result',
        (data) => (data.type === 'ovb-result' ? data.report : undefined),
        (id) => ({
          type: 'verify-ovb',
          id,
          bundleBytes,
          ...(trustRootJson !== undefined ? { trustRootJson } : {}),
          ...(locale ? { locale } : {}),
        }),
        normalizedOptions,
      );
    },
    tamperOvbReceiptByte: (bundleBytes, receiptIndex, callOptions) =>
      runInEphemeralWorker<Uint8Array>(
        'tamper-result',
        (data) => (data.type === 'tamper-result' ? data.bundleBytes : undefined),
        (id) => ({ type: 'tamper-ovb', id, bundleBytes, receiptIndex }),
        callOptions,
      ),
    validateTrustRoot: (trustRootJson, callOptions) =>
      runInEphemeralWorker<TrustRootValidation>(
        'trust-root-result',
        (data) => (data.type === 'trust-root-result' ? data.validation : undefined),
        (id) => ({ type: 'validate-trust-root', id, trustRootJson }),
        callOptions,
      ),
    dispose: () => {
      for (const controller of [...activeControllers]) {
        controller.abort();
      }
      activeControllers.clear();
    },
  };
}

/**
 * Inicializa o verificador pelo caminho do navegador num Web Worker dedicado.
 *
 * Por padrão (`'persistent'`), delega ao worker persistente supervisionado em
 * `verify-worker-supervisor.ts` com reinício automático, tempo limite,
 * cancelamento e disjuntor contra falhas repetidas.
 *
 * Com `{ mode: 'ephemeral' }`, valida suporte a Web Workers e WebAssembly uma
 * vez na inicialização e devolve uma fachada sem estado que cria e encerra um
 * worker isolado por verificação.
 */
export function loadVerify(options?: LoadVerifyOptions): Promise<VerifyApi> {
  if (options?.mode === 'ephemeral') {
    try {
      assertVerifierRuntimeSupport();
      return Promise.resolve(
        createEphemeralVerifyApi({ defaultTimeoutMs: options.defaultTimeoutMs }),
      );
    } catch (error: unknown) {
      return Promise.reject(error instanceof Error ? error : new Error(String(error)));
    }
  }

  return loadSupervisedVerify();
}
