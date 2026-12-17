/**
 * Supervisor puro em TypeScript para o Web Worker de verificação WASM.
 *
 * Isolado das importações diretas de `arkhe-verify-wasm` para que possa ser
 * testado e reutilizado sem acoplar o ciclo de vida do worker ao binário WASM.
 * Re-exportado por `verify-adapter.ts` como contrato público único da aplicação.
 */
import {
  type AttestationReport,
  DEFAULT_VERIFY_TIMEOUT_MS,
  extractTransferableBuffers,
  GGUF_STREAM_CHUNK_BYTES,
  type GgufAttestationReport,
  type GgufHeaderReport,
  type GgufPrefixInspection,
  type GgufStreamInspection,
  type GgufStreamProgress,
  type OvbBundleInput,
  type OvbVerificationReport,
  type TrustRootValidation,
  VerifyWorkerError,
  type VerifyWorkerRequest,
  type VerifyWorkerResponse,
} from './verify-protocol';

/** Número máximo de falhas do worker dentro da janela antes de abrir o disjuntor. */
export const DEFAULT_WORKER_MAX_CRASHES = 3;

/** Janela deslizante (em ms) para contagem de falhas consecutivas do worker (60s). */
export const DEFAULT_WORKER_CRASH_WINDOW_MS = 60_000;

/** Opções opcionais por pedido para `VerifyApi` (tempo limite, cancelamento, idioma e transferência). */
export interface VerifyRequestOptions {
  /** Tempo máximo em milissegundos antes de cancelar o pedido e reiniciar o worker. */
  timeoutMs?: number;
  /** Sinal de cancelamento externo (`AbortController.signal`). */
  signal?: AbortSignal;
  /** Código BCP-47 usado pelo WASM para localizar diagnósticos `.ovb`. */
  locale?: string;
  /**
   * Quando `true`, transfere o `ArrayBuffer` exclusivo de `bundleBytes` para o worker
   * sem cópia estruturada (destacando o buffer no chamador). Padrão: `false`.
   */
  transfer?: boolean;
}

/** Eventos de ciclo de vida emitidos pelo supervisor do Web Worker. */
export type VerifyWorkerLifecycleEvent =
  | { kind: 'ready' }
  | { kind: 'recovering'; reason: string; attempt: number; maxAttempts: number }
  | { kind: 'failed'; reason: string; circuitOpen: boolean };

/** Ouvinte de transições de ciclo de vida do Web Worker de verificação. */
export type VerifyWorkerLifecycleListener = (event: VerifyWorkerLifecycleEvent) => void;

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

/** Fábrica de instâncias `WorkerLike` usada pelo supervisor para reinício automático. */
export type WorkerFactory = () => WorkerLike;

/** Opções de supervisão para `createWorkerVerifyApi`. */
export interface WorkerSupervisorOptions {
  /** Callback executado quando `dispose()` encerra definitivamente o adaptador. */
  onDispose?: () => void;
  /** Tempo limite padrão por pedido em ms (padrão: `DEFAULT_VERIFY_TIMEOUT_MS`). */
  defaultTimeoutMs?: number;
  /** Máximo de falhas na janela antes de abrir o disjuntor (padrão: `DEFAULT_WORKER_MAX_CRASHES`). */
  maxCrashes?: number;
  /** Janela de contagem de falhas em ms (padrão: `DEFAULT_WORKER_CRASH_WINDOW_MS`). */
  crashWindowMs?: number;
  /** Relógio injetável para testes determinísticos. */
  now?: () => number;
}

/** Opções para inspeção GGUF em streaming via Web Worker. */
export interface GgufStreamOptions {
  /** Sinal de cancelamento externo (`AbortController.signal`). */
  signal?: AbortSignal;
  /** Callback invocado após cada bloco de 4 MiB processado no worker. */
  onProgress?: (progress: GgufStreamProgress) => void;
  /** Tamanho do bloco em bytes (padrão: 4 MiB). */
  chunkSizeBytes?: number;
}

/** O que a app pode pedir ao verificador (executa num Web Worker dedicado). */
export interface VerifyApi {
  /** Confere uma atestação JSON legada fora da thread principal. */
  verifyAttestation(
    attestationJson: string,
    trustRootJson: string,
    options?: VerifyRequestOptions,
  ): Promise<AttestationReport>;

  /** Verifica um pacote `.ovb` (ZIP v2) fora da thread principal. */
  verifyOvbBundle(
    bundleBytes: OvbBundleInput,
    trustRootJson?: string,
    options?: VerifyRequestOptions | string,
  ): Promise<OvbVerificationReport>;

  /** Altera 1 byte num recibo `.ovb` em memória fora da thread principal. */
  tamperOvbReceiptByte(
    bundleBytes: OvbBundleInput,
    receiptIndex: number,
    options?: VerifyRequestOptions,
  ): Promise<Uint8Array>;

  /** Valida um trust root JSON fora da thread principal. */
  validateTrustRoot(
    trustRootJson: string,
    options?: VerifyRequestOptions,
  ): Promise<TrustRootValidation>;

  /** Inspeciona o cabeçalho e metadados KV de um prefixo GGUF fora da thread principal. */
  inspectGgufPrefix?(
    prefixBytes: Uint8Array,
    totalFileBytes: number,
    fullFileInput?: OvbBundleInput,
    options?: VerifyRequestOptions,
  ): Promise<GgufPrefixInspection>;

  /**
   * Inspeciona um modelo `.gguf` em streaming no Web Worker em blocos de 4 MiB
   * transferíveis (no máximo 1 bloco em voo por vez).
   */
  inspectGgufStream?(file: Blob, options?: GgufStreamOptions): Promise<GgufStreamInspection>;

  /**
   * Verifica uma atestação Ed25519 ou ML-DSA-65 contra o digest SHA-256
   * calculado de um modelo GGUF.
   */
  verifyGgufAttestationDigest?(
    header: GgufHeaderReport,
    modelDigestHex: string,
    modelBytes: number,
    attestationJson: string,
    trustRootJson: string,
    options?: VerifyRequestOptions,
  ): Promise<GgufAttestationReport>;

  /**
   * Subscreve transições de ciclo de vida do worker (`ready`, `recovering`, `failed`).
   * Devolve uma função para cancelar a subscrição.
   */
  onLifecycleChange?(listener: VerifyWorkerLifecycleListener): () => void;

  /**
   * Reinicia manualmente o Web Worker, redefinindo o disjuntor de falhas.
   */
  restart?(): Promise<void>;

  /**
   * Termina o Web Worker subjacente e rejeita quaisquer pedidos ainda em voo.
   * Idempotente: chamadas adicionais não têm efeito.
   */
  dispose(): void;
}

type PendingRequest =
  | {
      kind: 'attestation';
      resolve: (report: AttestationReport) => void;
      reject: (error: Error) => void;
      cleanup: () => void;
    }
  | {
      kind: 'ovb';
      resolve: (report: OvbVerificationReport) => void;
      reject: (error: Error) => void;
      cleanup: () => void;
    }
  | {
      kind: 'tamper';
      resolve: (bytes: Uint8Array) => void;
      reject: (error: Error) => void;
      cleanup: () => void;
    }
  | {
      kind: 'trust-root';
      resolve: (validation: TrustRootValidation) => void;
      reject: (error: Error) => void;
      cleanup: () => void;
    }
  | {
      kind: 'gguf-attestation';
      resolve: (report: GgufAttestationReport) => void;
      reject: (error: Error) => void;
      cleanup: () => void;
    }
  | {
      kind: 'gguf-prefix';
      resolve: (inspection: GgufPrefixInspection) => void;
      reject: (error: Error) => void;
      cleanup: () => void;
    };

interface PendingGgufStream {
  onAck: (bytesProcessed: number, totalBytes: number) => void;
  onResult: (inspection: GgufStreamInspection) => void;
  onCancelled: () => void;
  onError: (error: Error) => void;
}

function normalizeSupervisorOptions(
  onDisposeOrOptions?: (() => void) | WorkerSupervisorOptions,
): Required<
  Pick<WorkerSupervisorOptions, 'defaultTimeoutMs' | 'maxCrashes' | 'crashWindowMs' | 'now'>
> &
  Pick<WorkerSupervisorOptions, 'onDispose'> {
  if (typeof onDisposeOrOptions === 'function') {
    return {
      onDispose: onDisposeOrOptions,
      defaultTimeoutMs: DEFAULT_VERIFY_TIMEOUT_MS,
      maxCrashes: DEFAULT_WORKER_MAX_CRASHES,
      crashWindowMs: DEFAULT_WORKER_CRASH_WINDOW_MS,
      now: () => Date.now(),
    };
  }
  return {
    onDispose: onDisposeOrOptions?.onDispose,
    defaultTimeoutMs: onDisposeOrOptions?.defaultTimeoutMs ?? DEFAULT_VERIFY_TIMEOUT_MS,
    maxCrashes: onDisposeOrOptions?.maxCrashes ?? DEFAULT_WORKER_MAX_CRASHES,
    crashWindowMs: onDisposeOrOptions?.crashWindowMs ?? DEFAULT_WORKER_CRASH_WINDOW_MS,
    now: onDisposeOrOptions?.now ?? (() => Date.now()),
  };
}

/**
 * Envolve um Web Worker (ou fábrica de Web Workers) no protocolo tipado de
 * `VerifyApi`, com supervisão de reinício automático, tempo limite por pedido,
 * cancelamento via `AbortSignal` e disjuntor contra falhas repetidas.
 */
export function createWorkerVerifyApi(
  workerOrFactory: WorkerLike | WorkerFactory,
  onDisposeOrOptions?: (() => void) | WorkerSupervisorOptions,
): Promise<VerifyApi> {
  const supervisor = normalizeSupervisorOptions(onDisposeOrOptions);
  const workerFactory: WorkerFactory | null =
    typeof workerOrFactory === 'function' ? workerOrFactory : null;
  let initialWorker: WorkerLike | null =
    typeof workerOrFactory === 'function' ? null : workerOrFactory;

  return new Promise<VerifyApi>((resolveInit, rejectInit) => {
    let settledInit = false;
    let disposed = false;
    let circuitOpen = false;
    let nextRequestId = 1;
    let activeWorker: WorkerLike | null = null;
    let activeCleanupListeners: (() => void) | null = null;
    let workerReady = false;
    let readyPromise: Promise<void> | null = null;
    let resolveReady: (() => void) | null = null;
    let rejectReady: ((error: Error) => void) | null = null;

    const crashTimestamps: number[] = [];
    const pending = new Map<number, PendingRequest>();
    const pendingStreams = new Map<number, PendingGgufStream>();
    const lifecycleListeners = new Set<VerifyWorkerLifecycleListener>();

    const emitLifecycle = (event: VerifyWorkerLifecycleEvent) => {
      for (const listener of [...lifecycleListeners]) {
        listener(event);
      }
    };

    const detachAndTerminateActiveWorker = () => {
      const worker = activeWorker;
      const removeListeners = activeCleanupListeners;
      activeWorker = null;
      activeCleanupListeners = null;
      workerReady = false;
      removeListeners?.();
      worker?.terminate();
    };

    const failAllPending = (reason: Error) => {
      const entries = [...pending.values()];
      pending.clear();
      for (const entry of entries) {
        entry.cleanup();
        entry.reject(reason);
      }
      const streams = [...pendingStreams.values()];
      pendingStreams.clear();
      for (const stream of streams) {
        stream.onError(reason);
      }
    };

    const settleReadyWithError = (error: Error) => {
      const reject = rejectReady;
      readyPromise = null;
      resolveReady = null;
      rejectReady = null;
      reject?.(error);
    };

    const settleReadySuccess = () => {
      const resolve = resolveReady;
      readyPromise = null;
      resolveReady = null;
      rejectReady = null;
      resolve?.();
    };

    const dispose = () => {
      if (disposed) return;
      disposed = true;
      const reason = new VerifyWorkerError(
        'worker-disposed',
        'Verificação cancelada: o verificador WASM foi encerrado.',
      );
      failAllPending(reason);
      settleReadyWithError(reason);
      detachAndTerminateActiveWorker();
      lifecycleListeners.clear();
      supervisor.onDispose?.();
    };

    const openCircuit = (message: string) => {
      circuitOpen = true;
      detachAndTerminateActiveWorker();
      const error = new VerifyWorkerError('worker-circuit-open', message);
      failAllPending(error);
      settleReadyWithError(error);
      emitLifecycle({ kind: 'failed', reason: message, circuitOpen: true });
      if (workerFactory === null && !disposed) {
        disposed = true;
        lifecycleListeners.clear();
        supervisor.onDispose?.();
      }
    };

    const respawnWorker = (
      reason: string,
      attempt: number,
      countAsRecovery: boolean,
    ): Promise<void> => {
      if (disposed) {
        return Promise.reject(
          new VerifyWorkerError('worker-disposed', 'O verificador WASM foi encerrado.'),
        );
      }
      if (workerFactory === null) {
        openCircuit(reason);
        return Promise.reject(new VerifyWorkerError('worker-circuit-open', reason));
      }
      if (countAsRecovery) {
        emitLifecycle({
          kind: 'recovering',
          reason,
          attempt,
          maxAttempts: supervisor.maxCrashes,
        });
      }
      return spawnWorker(false);
    };

    const handleWorkerCrash = (message: string) => {
      if (disposed) return;

      if (!settledInit) {
        settledInit = true;
        disposed = true;
        detachAndTerminateActiveWorker();
        supervisor.onDispose?.();
        rejectInit(new Error(message));
        return;
      }

      detachAndTerminateActiveWorker();
      const crashError = new VerifyWorkerError('worker-crash', message);
      failAllPending(crashError);

      if (workerFactory === null) {
        disposed = true;
        settleReadyWithError(crashError);
        emitLifecycle({ kind: 'failed', reason: message, circuitOpen: true });
        lifecycleListeners.clear();
        supervisor.onDispose?.();
        return;
      }

      const now = supervisor.now();
      const cutoff = now - supervisor.crashWindowMs;
      while (crashTimestamps.length > 0 && crashTimestamps[0] < cutoff) {
        crashTimestamps.shift();
      }
      crashTimestamps.push(now);

      if (crashTimestamps.length >= supervisor.maxCrashes) {
        openCircuit(message);
        return;
      }

      void respawnWorker(message, crashTimestamps.length, true).catch(() => undefined);
    };

    const buildApi = (): VerifyApi => ({
      verifyAttestation: (attestationJson, trustRootJson, options) =>
        sendRequest<AttestationReport>(
          (resolve, reject, cleanup) => ({ kind: 'attestation', resolve, reject, cleanup }),
          (id) => ({ type: 'verify', id, attestationJson, trustRootJson }),
          options,
        ),
      verifyOvbBundle: (bundleBytes, trustRootJson, optionsOrLocale) => {
        const normalizedOptions: VerifyRequestOptions | undefined =
          typeof optionsOrLocale === 'string' ? { locale: optionsOrLocale } : optionsOrLocale;
        const locale = normalizedOptions?.locale?.trim();
        return sendRequest<OvbVerificationReport>(
          (resolve, reject, cleanup) => ({ kind: 'ovb', resolve, reject, cleanup }),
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
      tamperOvbReceiptByte: (bundleBytes, receiptIndex, options) =>
        sendRequest<Uint8Array>(
          (resolve, reject, cleanup) => ({ kind: 'tamper', resolve, reject, cleanup }),
          (id) => ({ type: 'tamper-ovb', id, bundleBytes, receiptIndex }),
          options,
        ),
      validateTrustRoot: (trustRootJson, options) =>
        sendRequest<TrustRootValidation>(
          (resolve, reject, cleanup) => ({ kind: 'trust-root', resolve, reject, cleanup }),
          (id) => ({ type: 'validate-trust-root', id, trustRootJson }),
          options,
        ),
      inspectGgufStream: (file, options) => runGgufStream(file, options),
      verifyGgufAttestationDigest: (
        header,
        modelDigestHex,
        modelBytes,
        attestationJson,
        trustRootJson,
        options,
      ) =>
        sendRequest<GgufAttestationReport>(
          (resolve, reject, cleanup) => ({ kind: 'gguf-attestation', resolve, reject, cleanup }),
          (id) => ({
            type: 'verify-gguf-attestation',
            id,
            headerJson: JSON.stringify(header),
            modelDigestHex,
            modelBytes,
            attestationJson,
            trustRootJson,
          }),
          options,
        ),
      inspectGgufPrefix: (prefixBytes, totalFileBytes, fullFileInput, options) =>
        sendRequest<GgufPrefixInspection>(
          (resolve, reject, cleanup) => ({ kind: 'gguf-prefix', resolve, reject, cleanup }),
          (id) => ({
            type: 'inspect-gguf-prefix',
            id,
            prefixBytes,
            totalFileBytes,
            ...(fullFileInput !== undefined ? { fullFileInput } : {}),
          }),
          options,
        ),
      onLifecycleChange: (listener) => {
        if (disposed) return () => undefined;
        lifecycleListeners.add(listener);
        return () => {
          lifecycleListeners.delete(listener);
        };
      },
      restart: () => {
        if (disposed) {
          return Promise.reject(
            new VerifyWorkerError('worker-disposed', 'O verificador WASM foi encerrado.'),
          );
        }
        if (workerFactory === null) {
          return Promise.reject(
            new VerifyWorkerError(
              'worker-circuit-open',
              'Não é possível reiniciar um worker sem fábrica configurada.',
            ),
          );
        }
        crashTimestamps.length = 0;
        circuitOpen = false;
        failAllPending(
          new VerifyWorkerError(
            'worker-aborted',
            'Verificação cancelada durante o reinício manual do verificador.',
          ),
        );
        detachAndTerminateActiveWorker();
        return respawnWorker('manual-restart', 0, true);
      },
      dispose,
    });

    const spawnWorker = (isInitial: boolean): Promise<void> => {
      if (readyPromise !== null) {
        settleReadyWithError(
          new VerifyWorkerError('worker-aborted', 'Substituindo inicialização anterior do worker.'),
        );
      }

      const nextReadyPromise = new Promise<void>((resolve, reject) => {
        resolveReady = resolve;
        rejectReady = reject;
      });
      readyPromise = nextReadyPromise;

      let worker: WorkerLike;
      try {
        if (isInitial && initialWorker !== null) {
          worker = initialWorker;
          initialWorker = null;
        } else if (workerFactory !== null) {
          worker = workerFactory();
        } else {
          throw new Error('Fábrica de Web Worker não disponível.');
        }
      } catch (error: unknown) {
        const message = error instanceof Error ? error.message : String(error);
        handleWorkerCrash(message);
        return nextReadyPromise;
      }

      activeWorker = worker;
      workerReady = false;

      const onMessage = (event: MessageEvent<VerifyWorkerResponse>) => {
        if (worker !== activeWorker || disposed) return;
        const data = event.data;

        if (!workerReady) {
          if (data.type === 'ready') {
            workerReady = true;
            settleReadySuccess();
            if (!settledInit) {
              settledInit = true;
              resolveInit(buildApi());
            } else {
              emitLifecycle({ kind: 'ready' });
            }
            return;
          }
          if (data.type === 'init-error') {
            handleWorkerCrash(data.message || 'Falha ao inicializar o verificador WASM no worker.');
          }
          return;
        }

        if (data.type === 'result') {
          const entry = pending.get(data.id);
          if (entry && entry.kind === 'attestation') {
            pending.delete(data.id);
            entry.cleanup();
            entry.resolve(data.report);
          }
          return;
        }

        if (data.type === 'ovb-result') {
          const entry = pending.get(data.id);
          if (entry && entry.kind === 'ovb') {
            pending.delete(data.id);
            entry.cleanup();
            entry.resolve(data.report);
          }
          return;
        }

        if (data.type === 'tamper-result') {
          const entry = pending.get(data.id);
          if (entry && entry.kind === 'tamper') {
            pending.delete(data.id);
            entry.cleanup();
            entry.resolve(data.bundleBytes);
          }
          return;
        }

        if (data.type === 'trust-root-result') {
          const entry = pending.get(data.id);
          if (entry && entry.kind === 'trust-root') {
            pending.delete(data.id);
            entry.cleanup();
            entry.resolve(data.validation);
          }
          return;
        }

        if (data.type === 'gguf-attestation-result') {
          const entry = pending.get(data.id);
          if (entry && entry.kind === 'gguf-attestation') {
            pending.delete(data.id);
            entry.cleanup();
            entry.resolve(data.report);
          }
          return;
        }

        if (data.type === 'gguf-stream-ack') {
          pendingStreams.get(data.id)?.onAck(data.bytesProcessed, data.totalBytes);
          return;
        }

        if (data.type === 'gguf-stream-result') {
          const stream = pendingStreams.get(data.id);
          if (stream) {
            pendingStreams.delete(data.id);
            stream.onResult(data.inspection);
          }
          return;
        }

        if (data.type === 'gguf-stream-cancelled') {
          const stream = pendingStreams.get(data.id);
          if (stream) {
            pendingStreams.delete(data.id);
            stream.onCancelled();
          }
          return;
        }

        if (data.type === 'gguf-prefix-result') {
          const entry = pending.get(data.id);
          if (entry && entry.kind === 'gguf-prefix') {
            pending.delete(data.id);
            entry.cleanup();
            entry.resolve(data.inspection);
          }
          return;
        }

        if (data.type === 'error') {
          const entry = pending.get(data.id);
          if (entry) {
            pending.delete(data.id);
            entry.cleanup();
            entry.reject(new Error(data.message));
            return;
          }
          const stream = pendingStreams.get(data.id);
          if (stream) {
            pendingStreams.delete(data.id);
            stream.onError(new Error(data.message));
          }
        }
      };

      const onError = (event: ErrorEvent) => {
        if (worker !== activeWorker || disposed) return;
        const message =
          typeof event.message === 'string' && event.message.trim() !== ''
            ? event.message
            : 'Erro inesperado no Web Worker de verificação WASM.';
        handleWorkerCrash(message);
      };

      const onMessageError = () => {
        if (worker !== activeWorker || disposed) return;
        handleWorkerCrash('Falha ao desserializar mensagem do Web Worker de verificação WASM.');
      };

      worker.addEventListener('message', onMessage);
      worker.addEventListener('error', onError);
      worker.addEventListener('messageerror', onMessageError);

      activeCleanupListeners = () => {
        worker.removeEventListener('message', onMessage);
        worker.removeEventListener('error', onError);
        worker.removeEventListener('messageerror', onMessageError);
      };

      try {
        worker.postMessage({ type: 'init' });
      } catch (error: unknown) {
        handleWorkerCrash(error instanceof Error ? error.message : String(error));
      }

      return nextReadyPromise;
    };

    const sendRequest = <T>(
      makeEntry: (
        resolve: (value: T) => void,
        reject: (error: Error) => void,
        cleanup: () => void,
      ) => PendingRequest,
      makeMessage: (id: number) => VerifyWorkerRequest,
      options?: VerifyRequestOptions,
    ): Promise<T> => {
      if (disposed) {
        return Promise.reject(
          new VerifyWorkerError('worker-disposed', 'O verificador WASM foi encerrado.'),
        );
      }
      if (circuitOpen) {
        return Promise.reject(
          new VerifyWorkerError(
            'worker-circuit-open',
            'O verificador local está temporariamente indisponível após falhas repetidas. Reinicie o verificador para continuar.',
          ),
        );
      }
      const signal = options?.signal;
      if (signal?.aborted) {
        return Promise.reject(
          new VerifyWorkerError('worker-aborted', 'Verificação cancelada pelo usuário.'),
        );
      }

      const timeoutMs = options?.timeoutMs ?? supervisor.defaultTimeoutMs;
      const id = nextRequestId++;

      return new Promise<T>((resolve, reject) => {
        let settled = false;
        let postedToWorker = false;
        let timerId: ReturnType<typeof setTimeout> | null = null;

        const cleanup = () => {
          if (timerId !== null) {
            clearTimeout(timerId);
            timerId = null;
          }
          if (signal) {
            signal.removeEventListener('abort', onAbort);
          }
        };

        const rejectOnce = (error: Error) => {
          if (settled) return;
          settled = true;
          pending.delete(id);
          cleanup();
          reject(error);
        };

        const resolveOnce = (value: T) => {
          if (settled) return;
          settled = true;
          pending.delete(id);
          cleanup();
          resolve(value);
        };

        const terminateAndRespawn = (reason: string, otherPendingError: VerifyWorkerError) => {
          detachAndTerminateActiveWorker();
          failAllPending(otherPendingError);
          if (workerFactory !== null && !disposed && !circuitOpen) {
            void respawnWorker(reason, crashTimestamps.length, true).catch(() => undefined);
          }
        };

        const onAbort = () => {
          const abortError = new VerifyWorkerError(
            'worker-aborted',
            'Verificação cancelada pelo usuário.',
          );
          rejectOnce(abortError);
          if (postedToWorker) {
            terminateAndRespawn('request-aborted', abortError);
          }
        };

        const onTimeout = () => {
          const timeoutError = new VerifyWorkerError(
            'worker-timeout',
            `A verificação excedeu o tempo limite de ${timeoutMs} ms.`,
            { timeoutMs },
          );
          rejectOnce(timeoutError);
          if (postedToWorker) {
            terminateAndRespawn('request-timeout', timeoutError);
          }
        };

        if (signal) {
          signal.addEventListener('abort', onAbort, { once: true });
        }

        if (timeoutMs > 0 && Number.isFinite(timeoutMs)) {
          timerId = setTimeout(onTimeout, timeoutMs);
        }

        const dispatchToActiveWorker = () => {
          if (settled || disposed) return;
          if (circuitOpen || activeWorker === null || !workerReady) {
            rejectOnce(
              new VerifyWorkerError(
                circuitOpen ? 'worker-circuit-open' : 'worker-crash',
                'O verificador WASM não está pronto para processar o pedido.',
              ),
            );
            return;
          }
          pending.set(id, makeEntry(resolveOnce, rejectOnce, cleanup));
          postedToWorker = true;
          try {
            const message = makeMessage(id);
            const transfer =
              options?.transfer === true &&
              (message.type === 'verify-ovb' || message.type === 'tamper-ovb') &&
              message.bundleBytes instanceof Uint8Array
                ? extractTransferableBuffers(message.bundleBytes)
                : options?.transfer === true && message.type === 'inspect-gguf-prefix'
                  ? extractTransferableBuffers(message.prefixBytes)
                  : [];
            if (transfer.length > 0) {
              activeWorker.postMessage(message, transfer);
            } else {
              activeWorker.postMessage(message);
            }
          } catch (error: unknown) {
            const message = error instanceof Error ? error.message : String(error);
            rejectOnce(new VerifyWorkerError('worker-crash', message));
          }
        };

        // Caminho rápido para worker aquecido: sem saltos assíncronos adicionais.
        if (workerReady && activeWorker !== null) {
          dispatchToActiveWorker();
          return;
        }

        // Worker em recuperação automática: aguarda ficar pronto e despacha em seguida.
        if (readyPromise !== null) {
          void readyPromise.then(
            () => {
              dispatchToActiveWorker();
            },
            (error: unknown) => {
              rejectOnce(
                error instanceof Error
                  ? error
                  : new VerifyWorkerError('worker-crash', String(error)),
              );
            },
          );
          return;
        }

        rejectOnce(
          new VerifyWorkerError(
            'worker-crash',
            'O verificador WASM não está disponível no momento.',
          ),
        );
      });
    };

    const runGgufStream = async (
      file: Blob,
      options?: GgufStreamOptions,
    ): Promise<GgufStreamInspection> => {
      if (disposed) {
        throw new VerifyWorkerError('worker-disposed', 'O verificador WASM foi encerrado.');
      }
      if (circuitOpen) {
        throw new VerifyWorkerError(
          'worker-circuit-open',
          'O verificador local está temporariamente indisponível após falhas repetidas. Reinicie o verificador para continuar.',
        );
      }
      const signal = options?.signal;
      if (signal?.aborted) {
        throw new VerifyWorkerError('worker-aborted', 'Verificação cancelada pelo usuário.');
      }

      if (!workerReady || activeWorker === null) {
        if (readyPromise !== null) {
          await readyPromise;
        } else {
          throw new VerifyWorkerError(
            'worker-crash',
            'O verificador WASM não está disponível no momento.',
          );
        }
      }

      if (disposed || circuitOpen || activeWorker === null || !workerReady) {
        throw new VerifyWorkerError(
          circuitOpen ? 'worker-circuit-open' : 'worker-crash',
          'O verificador WASM não está pronto para processar o pedido.',
        );
      }

      if (signal?.aborted) {
        throw new VerifyWorkerError('worker-aborted', 'Verificação cancelada pelo usuário.');
      }

      const worker = activeWorker;
      const id = nextRequestId++;
      const totalBytes = file.size;
      const chunkSize =
        typeof options?.chunkSizeBytes === 'number' &&
        Number.isFinite(options.chunkSizeBytes) &&
        options.chunkSizeBytes > 0
          ? Math.floor(options.chunkSizeBytes)
          : GGUF_STREAM_CHUNK_BYTES;

      let aborted = false;
      let streamStarted = false;
      let rejectPendingStep: ((error: Error) => void) | null = null;
      let resolveAck: ((ack: { bytesProcessed: number; totalBytes: number }) => void) | null = null;
      let resolveFinal: ((inspection: GgufStreamInspection) => void) | null = null;

      const cancelError = () =>
        new VerifyWorkerError('worker-aborted', 'Inspeção GGUF cancelada pelo usuário.');

      const onAbort = () => {
        if (aborted) return;
        aborted = true;
        if (streamStarted && activeWorker === worker && !disposed) {
          try {
            worker.postMessage({ type: 'gguf-stream-cancel', id });
          } catch {
            // Ignora falha ao enviar cancelamento se o worker já caiu.
          }
        }
        const rejectStep = rejectPendingStep;
        rejectPendingStep = null;
        resolveAck = null;
        resolveFinal = null;
        pendingStreams.delete(id);
        rejectStep?.(cancelError());
      };

      pendingStreams.set(id, {
        onAck: (bytesProcessed, ackTotal) => {
          const resolve = resolveAck;
          resolveAck = null;
          rejectPendingStep = null;
          resolve?.({ bytesProcessed, totalBytes: ackTotal });
        },
        onResult: (inspection) => {
          const resolve = resolveFinal;
          resolveFinal = null;
          rejectPendingStep = null;
          resolve?.(inspection);
        },
        onCancelled: () => {
          const rejectStep = rejectPendingStep;
          rejectPendingStep = null;
          resolveAck = null;
          resolveFinal = null;
          rejectStep?.(cancelError());
        },
        onError: (error) => {
          const rejectStep = rejectPendingStep;
          rejectPendingStep = null;
          resolveAck = null;
          resolveFinal = null;
          rejectStep?.(error);
        },
      });

      if (signal) {
        signal.addEventListener('abort', onAbort, { once: true });
      }

      const awaitAck = () =>
        new Promise<{ bytesProcessed: number; totalBytes: number }>((resolve, reject) => {
          if (aborted || signal?.aborted) {
            reject(cancelError());
            return;
          }
          resolveAck = resolve;
          rejectPendingStep = reject;
        });

      const awaitResult = () =>
        new Promise<GgufStreamInspection>((resolve, reject) => {
          if (aborted || signal?.aborted) {
            reject(cancelError());
            return;
          }
          resolveFinal = resolve;
          rejectPendingStep = reject;
        });

      try {
        const startAckPromise = awaitAck();
        streamStarted = true;
        worker.postMessage({ type: 'gguf-stream-start', id, totalBytes });
        await startAckPromise;

        options?.onProgress?.({
          bytesProcessed: 0,
          totalBytes,
          percent: totalBytes === 0 ? 100 : 0,
        });

        for (let offset = 0; offset < totalBytes; offset += chunkSize) {
          if (aborted || signal?.aborted) {
            throw cancelError();
          }
          const end = Math.min(offset + chunkSize, totalBytes);
          const buffer = await file.slice(offset, end).arrayBuffer();
          if (aborted || signal?.aborted) {
            throw cancelError();
          }
          const chunk = new Uint8Array(buffer);
          const transfer = extractTransferableBuffers(chunk);
          const ackPromise = awaitAck();
          if (transfer.length > 0) {
            worker.postMessage({ type: 'gguf-stream-chunk', id, chunk }, transfer);
          } else {
            worker.postMessage({ type: 'gguf-stream-chunk', id, chunk });
          }
          const ack = await ackPromise;
          options?.onProgress?.({
            bytesProcessed: ack.bytesProcessed,
            totalBytes: ack.totalBytes,
            percent:
              ack.totalBytes > 0
                ? Math.min(100, Math.round((ack.bytesProcessed / ack.totalBytes) * 100))
                : 100,
          });
        }

        if (aborted || signal?.aborted) {
          throw cancelError();
        }
        const finalPromise = awaitResult();
        worker.postMessage({ type: 'gguf-stream-finish', id });
        return await finalPromise;
      } catch (error: unknown) {
        if (streamStarted && !aborted && activeWorker === worker && !disposed) {
          try {
            worker.postMessage({ type: 'gguf-stream-cancel', id });
          } catch {
            // Ignora erro de limpeza no cancelamento.
          }
        }
        throw error;
      } finally {
        pendingStreams.delete(id);
        if (signal) {
          signal.removeEventListener('abort', onAbort);
        }
      }
    };

    void spawnWorker(true);
  });
}

let pendingVerify: Promise<VerifyApi> | null = null;

/**
 * Inicializa o verificador pelo caminho do navegador num Web Worker dedicado.
 */
export function loadVerify(): Promise<VerifyApi> {
  if (pendingVerify === null) {
    let promise: Promise<VerifyApi> | null = null;
    promise = (async () => {
      if (typeof Worker === 'undefined') {
        throw new Error(
          'Web Workers não estão disponíveis neste ambiente; não é possível inicializar o verificador WASM.',
        );
      }
      const createWorker: WorkerFactory = () =>
        new Worker(new URL('./verify-worker.ts', import.meta.url), {
          type: 'module',
        });
      return createWorkerVerifyApi(createWorker, {
        onDispose: () => {
          if (promise !== null && pendingVerify === promise) {
            pendingVerify = null;
          }
        },
      });
    })().catch((error: unknown) => {
      if (promise !== null && pendingVerify === promise) {
        pendingVerify = null;
      }
      throw error;
    });
    pendingVerify = promise;
  }
  return pendingVerify;
}
