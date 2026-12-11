/**
 * A fronteira com o WASM — juntamente com [`verify-worker.ts`](./verify-worker.ts),
 * os únicos dois módulos da app que sabem que existe um WebAssembly
 * (`crates/arkhe-verify-wasm`, alvo `web`) e onde ele vive no disco. O resto da
 * app fala só com `VerifyApi`.
 *
 * O artefacto consumido é o `pkg-web` (wasm-bindgen `--target web`), não o
 * `pkg/` (`--target nodejs`): o glue `web` é o que um navegador carrega — tem
 * `init`/`initSync` e resolve o `.wasm` por `import.meta.url`, que é o que faz
 * o Vite emitir o binário como asset no build de app.
 *
 * Em runtime de navegador/Tauri (`loadVerify`), a inicialização e a execução de
 * `verify_attestation` correm num Web Worker dedicado (`verify-worker.ts`) para
 * manter a thread principal da UI desbloqueada em atestações grandes. Nos testes
 * Node do Vitest, `initVerifyFromBytes` continua disponível de forma síncrona
 * sem exigir polyfill de Web Worker.
 *
 * Como (re)gerar o artefacto, a partir da raiz de `safe-core-monorepo`:
 *
 *     cargo build --release --target wasm32-unknown-unknown -p arkhe-verify-wasm
 *     wasm-bindgen --target web --out-dir crates/arkhe-verify-wasm/pkg-web \
 *       target/wasm32-unknown-unknown/release/arkhe_verify_wasm.wasm
 *
 * (`pkg-web/` é artefacto de build e não entra no git.)
 *
 * # Esta fronteira é uma de duas
 *
 * A outra é o [`gguf-adapter`](./gguf-adapter.ts), que fala com o **processo
 * Rust** (o comando `inspect_gguf_model` do casco Tauri) e não com o WASM. São
 * módulos separados e não um só porque as duas fronteiras têm disponibilidade
 * diferente — esta funciona no navegador **e** dentro do Tauri; a outra só
 * dentro do Tauri — e porque o contrato desta ("os módulos que conhecem o
 * WebAssembly") deixaria de ser verdade se aqui se soubesse também de um
 * processo nativo opcional. O cabeçalho do `gguf-adapter` detalha os quatro
 * eixos em que divergem.
 *
 * O que é comum aos dois: nenhum deles reimplementa verificação. Ambos delegam
 * no mesmo core (`arkhe-verify`), por cascas diferentes — "um core, duas
 * cascas".
 */
import {
  initSync,
  validate_trust_root,
  verify_attestation,
  verify_consistency,
  verify_mmr_consistency,
  verify_rekor_set,
} from '../../../safe-core-monorepo/crates/arkhe-verify-wasm/pkg-web/arkhe_verify_wasm.js';
import {
  type AttestationReport,
  parseReport,
  type VerifyWorkerRequest,
  type VerifyWorkerResponse,
} from './verify-protocol';

export { type AttestationReport, type CryptoSuite, parseReport } from './verify-protocol';

/** Resultado de validação de um trust root JSON pelo módulo WASM. */
export interface TrustRootValidation {
  ok: boolean;
  keyCount: number;
  fingerprints: string[];
  error: string | null;
}

/** Estreita a resposta JSON de `validate_trust_root` com fallback fail-closed. */
export function parseTrustRootValidation(reportJson: string): TrustRootValidation {
  const value = JSON.parse(reportJson) as {
    ok?: unknown;
    key_count?: unknown;
    fingerprints?: unknown;
    error?: unknown;
  };
  const fingerprints = Array.isArray(value.fingerprints)
    ? value.fingerprints.filter((item): item is string => typeof item === 'string')
    : [];
  const keyCount =
    typeof value.key_count === 'number' && Number.isInteger(value.key_count) && value.key_count >= 0
      ? value.key_count
      : 0;
  return {
    ok: value.ok === true,
    keyCount,
    fingerprints,
    error: typeof value.error === 'string' ? value.error : null,
  };
}

/** O que o verificador síncrono (`initVerifyFromBytes`, testes Node) expõe. */
export interface SyncVerifyApi {
  /**
   * Confere uma atestação completa contra um trust root de forma síncrona.
   *
   * Não lança sobre entradas não confiáveis: uma atestação (ou um trust root)
   * malformada devolve um relatório com `ok: false` e a causa em `error`.
   */
  verifyAttestation(attestationJson: string, trustRootJson: string): AttestationReport;
  /**
   * Valida um trust root JSON através de `TrustRoot::parse` no módulo WASM.
   *
   * Não lança sobre entradas malformadas: devolve `ok: false` com a causa em
   * `error` e `keyCount: 0`.
   */
  validateTrustRoot(trustRootJson: string): TrustRootValidation;
  /** Confere uma prova de consistência RFC 6962 entre dois tamanhos de árvore. */
  verifyConsistency?(
    firstSize: bigint,
    secondSize: bigint,
    firstRootHex: string,
    secondRootHex: string,
    proofHex: string,
  ): boolean;
  /** Confere uma prova de consistência MMR (BLAKE3) em JSON. */
  verifyMmrConsistency?(
    firstSize: bigint,
    secondSize: bigint,
    firstRootHex: string,
    secondRootHex: string,
    proofJson: string,
  ): boolean;
  /** Confere um Rekor `signedEntryTimestamp` (SET) em JSON contra o trust root. */
  verifyRekorSet?(setJson: string, trustRootJson: string): boolean;
}

/** O que a app pode pedir ao verificador (executa num Web Worker dedicado). */
export interface VerifyApi {
  /**
   * Confere uma atestação completa contra um trust root fora da thread principal.
   *
   * Não lança sobre entradas não confiáveis: uma atestação (ou um trust root)
   * malformada resolve para um relatório com `ok: false` e a causa em `error`.
   */
  verifyAttestation(attestationJson: string, trustRootJson: string): Promise<AttestationReport>;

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

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    return new Uint8Array([0xff]); // non-multiple of 32 bytes -> fails closed in WASM
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function syncApi(): SyncVerifyApi {
  return {
    verifyAttestation: (attestationJson, trustRootJson) =>
      parseReport(verify_attestation(attestationJson, trustRootJson)),
    validateTrustRoot: (trustRootJson) =>
      parseTrustRootValidation(validate_trust_root(trustRootJson)),
    verifyConsistency: (firstSize, secondSize, firstRootHex, secondRootHex, proofHex) =>
      verify_consistency(firstSize, secondSize, firstRootHex, secondRootHex, hexToBytes(proofHex)),
    verifyMmrConsistency: (firstSize, secondSize, firstRootHex, secondRootHex, proofJson) =>
      verify_mmr_consistency(firstSize, secondSize, firstRootHex, secondRootHex, proofJson),
    verifyRekorSet: (setJson, trustRootJson) => verify_rekor_set(setJson, trustRootJson),
  };
}

/**
 * Inicializa o verificador a partir dos bytes do módulo.
 *
 * Síncrono e sem `fetch` nem Web Worker: é o caminho que os testes de
 * integração em Node usam (o `.wasm` lido do disco) e o que um embed sem
 * bundler usaria. Passa pelo **mesmo** glue e pelo **mesmo** `parseReport` que
 * o [`loadVerify`] — não é um mock nem uma segunda implementação.
 */
export function initVerifyFromBytes(bytes: BufferSource | WebAssembly.Module): SyncVerifyApi {
  initSync({ module: bytes });
  return syncApi();
}

interface PendingRequest {
  resolve: (report: AttestationReport) => void;
  reject: (error: Error) => void;
}

/**
 * Envolve um Web Worker já instanciado no protocolo tipado de `VerifyApi`.
 *
 * Envia `{ type: 'init' }`, aguarda `{ type: 'ready' }` e só então resolve o
 * `VerifyApi`. Em caso de erro de arranque ou erro fatal do worker, termina-o e
 * rejeita os pedidos em curso.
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

    const onMessage = (event: MessageEvent<VerifyWorkerResponse>) => {
      const data = event.data;
      if (!settledInit) {
        if (data.type === 'ready') {
          settledInit = true;
          resolveInit({
            verifyAttestation(attestationJson, trustRootJson) {
              if (disposed) {
                return Promise.reject(new Error('O verificador WASM foi encerrado.'));
              }
              const id = nextRequestId++;
              return new Promise<AttestationReport>((resolve, reject) => {
                pending.set(id, { resolve, reject });
                try {
                  worker.postMessage({
                    type: 'verify',
                    id,
                    attestationJson,
                    trustRootJson,
                  });
                } catch (error: unknown) {
                  pending.delete(id);
                  reject(error instanceof Error ? error : new Error(String(error)));
                }
              });
            },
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
        if (entry) {
          pending.delete(data.id);
          entry.resolve(data.report);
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
 * Inicializa o verificador pelo caminho do navegador: cria um Web Worker
 * dedicado (`verify-worker.ts`, módulo ES) que carrega o glue `web` e resolve
 * o `.wasm` a partir de `import.meta.url` — o Vite empacota ambos em `dist-app/`.
 * É esta a entrada que a app usa.
 *
 * Em ambientes sem suporte a Web Workers (`typeof Worker === 'undefined'`),
 * rejeita com uma mensagem explícita; testes Node sem Worker devem usar
 * [`initVerifyFromBytes`].
 *
 * Partilha a mesma `Promise` em voo entre todos os chamadores concorrentes ou
 * repetidos (por exemplo, chamada antecipada em `main.tsx` e `useEffect` sob
 * `<StrictMode>`), evitando múltiplos workers e compilações. Em caso de falha
 * ou chamada a `dispose()`, limpa a cache para permitir novas tentativas.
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
