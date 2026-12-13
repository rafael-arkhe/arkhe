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

export {
  type AttestationReport,
  classifyOvbFailure,
  DEFAULT_EPHEMERAL_TIMEOUT_MS,
  extractTransferableBuffers,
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
  DEFAULT_WORKER_CRASH_WINDOW_MS,
  DEFAULT_WORKER_MAX_CRASHES,
  type VerifyRequestOptions,
  type VerifyWorkerLifecycleEvent,
  type VerifyWorkerLifecycleListener,
  type WorkerFactory,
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

/** Opções de execução por chamada no modo de worker efêmero. */
export interface VerifyCallOptions {
  /** Tempo máximo de parede (ms) antes de encerrar o worker isolado. */
  timeoutMs?: number;
  /** Sinal de cancelamento que termina imediatamente o worker em execução. */
  signal?: AbortSignal;
  /**
   * Quando `true`, transfere o `ArrayBuffer` exclusivo de `bundleBytes` para o worker
   * sem cópia estruturada (destacando o buffer no chamador). Padrão: `false`.
   */
  transfer?: boolean;
}

/** O que a app pode pedir ao verificador (executa num Web Worker dedicado). */
export interface VerifyApi {
  /** Confere uma atestação JSON legada fora da thread principal. */
  verifyAttestation(
    attestationJson: string,
    trustRootJson: string,
    options?: VerifyCallOptions,
  ): Promise<AttestationReport>;

  /** Verifica um pacote `.ovb` (ZIP v2) fora da thread principal. */
  verifyOvbBundle(
    bundleBytes: Uint8Array,
    trustRootJson?: string,
    options?: VerifyCallOptions,
  ): Promise<OvbVerificationReport>;

  /** Altera 1 byte num recibo `.ovb` em memória fora da thread principal. */
  tamperOvbReceiptByte(
    bundleBytes: Uint8Array,
    receiptIndex: number,
    options?: VerifyCallOptions,
  ): Promise<Uint8Array>;

  /** Valida um trust root JSON fora da thread principal. */
  validateTrustRoot(
    trustRootJson: string,
    options?: VerifyCallOptions,
  ): Promise<TrustRootValidation>;

  /**
   * Termina o(s) Web Worker(s) subjacente(s) e rejeita quaisquer pedidos ainda em voo.
   * Idempotente: chamadas adicionais não têm efeito.
   */
  dispose(): void;
}

/** Interface mínima de Worker consumida por `createWorkerVerifyApi` (facilita testes). */
export interface WorkerLike {
  postMessage(message: VerifyWorkerRequest, transfer?: Transferable[]): void;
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
      options?: VerifyCallOptions,
    ): Promise<T> => {
      if (disposed) {
        return Promise.reject(new Error('O verificador WASM foi encerrado.'));
      }
      const id = nextRequestId++;
      return new Promise<T>((resolve, reject) => {
        pending.set(id, makeEntry(resolve, reject));
        try {
          const message = makeMessage(id);
          const transfer =
            options?.transfer === true &&
            (message.type === 'verify-ovb' || message.type === 'tamper-ovb')
              ? extractTransferableBuffers(message.bundleBytes)
              : [];
          if (transfer.length > 0) {
            worker.postMessage(message, transfer);
          } else {
            worker.postMessage(message);
          }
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
            verifyAttestation: (attestationJson, trustRootJson, options) =>
              sendRequest<AttestationReport>(
                (resolve, reject) => ({ kind: 'attestation', resolve, reject }),
                (id) => ({ type: 'verify', id, attestationJson, trustRootJson }),
                options,
              ),
            verifyOvbBundle: (bundleBytes, trustRootJson, optionsOrLocale) => {
              const locale = typeof optionsOrLocale === 'string' ? optionsOrLocale : undefined;
              const options = typeof optionsOrLocale === 'string' ? undefined : optionsOrLocale;
              return sendRequest<OvbVerificationReport>(
                (resolve, reject) => ({ kind: 'ovb', resolve, reject }),
                (id) => ({
                  type: 'verify-ovb',
                  id,
                  bundleBytes,
                  ...(trustRootJson !== undefined ? { trustRootJson } : {}),
                  ...(locale !== undefined ? { locale } : {}),
                }),
                options,
              );
            },
            tamperOvbReceiptByte: (bundleBytes, receiptIndex, options) =>
              sendRequest<Uint8Array>(
                (resolve, reject) => ({ kind: 'tamper', resolve, reject }),
                (id) => ({ type: 'tamper-ovb', id, bundleBytes, receiptIndex }),
                options,
              ),
            validateTrustRoot: (trustRootJson, options) =>
              sendRequest<TrustRootValidation>(
                (resolve, reject) => ({ kind: 'trust-root', resolve, reject }),
                (id) => ({ type: 'validate-trust-root', id, trustRootJson }),
                options,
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
  message = '[ERR_WORKER_ABORTED] Verificação cancelada pelo utilizador.',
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
                  (message.type === 'verify-ovb' || message.type === 'tamper-ovb')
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
    verifyOvbBundle: (bundleBytes, trustRootJson, callOptions) =>
      runInEphemeralWorker<OvbVerificationReport>(
        'ovb-result',
        (data) => (data.type === 'ovb-result' ? data.report : undefined),
        (id) => ({
          type: 'verify-ovb',
          id,
          bundleBytes,
          ...(trustRootJson !== undefined ? { trustRootJson } : {}),
        }),
        callOptions,
      ),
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

let pendingVerify: Promise<VerifyApi> | null = null;

/**
 * Inicializa o verificador pelo caminho do navegador num Web Worker dedicado.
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

  if (pendingVerify === null) {
    const promise = (async () => {
      const worker = createDefaultModuleWorker();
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
