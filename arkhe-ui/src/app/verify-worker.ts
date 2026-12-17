/**
 * Web Worker dedicado para verificação offline de pacotes `.ovb` (ML-DSA-65,
 * BLAKE3, CBOR determinístico, MMR) e atestações JSON legadas via
 * `arkhe-verify-wasm`.
 *
 * Juntamente com `verify-adapter.ts`, é um dos dois únicos módulos de `arkhe-ui`
 * que importam `arkhe-verify-wasm`. Executa a inicialização do WASM e todas as
 * operações criptográficas fora da thread principal da UI.
 */
import initVerifyGlue, {
  GgufStreamInspector,
  sha256_hex,
  tamper_ovb_receipt_byte,
  validate_trust_root,
  verify_attestation,
  verify_gguf_attestation_digest,
  verify_ovb_bundle_with_locale,
  verify_ovb_bundle_with_trust_root,
} from '@arkhe/verify-wasm';
import { inspectGgufPrefixBytes } from './gguf-prefix-parser';
import {
  extractTransferableBuffers,
  formatWorkerError,
  parseGgufAttestationReport,
  parseGgufPrefixInspection,
  parseGgufStreamInspection,
  parseOvbReport,
  parseReport,
  parseTrustRootValidation,
  readOvbBundleBytes,
  type VerifyWorkerRequest,
  type VerifyWorkerResponse,
} from './verify-protocol';

/** Subconjunto mínimo do handle WASM `GgufStreamInspector` usado pelo worker. */
export interface GgufStreamInspectorLike {
  push_chunk(chunk: Uint8Array): number;
  bytes_processed(): number;
  finalize_json(): string;
  free(): void;
}

const MAX_BROWSER_HASH_BYTES = 32 * 1024 * 1024;

export interface VerifyWorkerDependencies {
  initWasm: () => Promise<unknown>;
  verifyAttestation: (attestationJson: string, trustRootJson: string) => string;
  verifyOvbBundleWithTrustRoot?: (bundleBytes: Uint8Array, trustRootJson: string) => string;
  verifyOvbBundleWithLocale?: (
    bundleBytes: Uint8Array,
    trustRootJson: string,
    locale: string,
  ) => string;
  tamperOvbReceiptByte?: (bundleBytes: Uint8Array, receiptIndex: number) => Uint8Array;
  validateTrustRoot?: (trustRootJson: string) => string;
  createGgufStreamInspector?: () => GgufStreamInspectorLike;
  verifyGgufAttestationDigest?: (
    headerJson: string,
    modelDigestHex: string,
    modelBytes: number,
    attestationJson: string,
    trustRootJson: string,
  ) => string;
  inspectGgufPrefix?: (prefixBytes: Uint8Array, totalFileBytes: bigint) => string;
  sha256Hex?: (bytes: Uint8Array) => string;
  postMessage: (message: VerifyWorkerResponse, transfer?: Transferable[]) => void;
}

/**
 * Cria o manipulador de mensagens do worker com dependências injetáveis
 * (usado pelo próprio worker em runtime e diretamente pelos testes unitários).
 */
export function createVerifyWorkerHandler(
  deps: VerifyWorkerDependencies,
): (request: VerifyWorkerRequest) => Promise<void> {
  let initialized = false;
  let initializing: Promise<void> | null = null;
  const activeStreams = new Map<
    number,
    { inspector: GgufStreamInspectorLike; totalBytes: number }
  >();

  const releaseStream = (id: number) => {
    const entry = activeStreams.get(id);
    if (!entry) return;
    activeStreams.delete(id);
    try {
      entry.inspector.free();
    } catch {
      // Ignora erro caso o handle WASM já tenha sido liberado.
    }
  };

  return async (request: VerifyWorkerRequest): Promise<void> => {
    if (request.type === 'init') {
      if (initialized) {
        deps.postMessage({ type: 'ready' });
        return;
      }
      if (initializing === null) {
        initializing = (async () => {
          await deps.initWasm();
          initialized = true;
        })();
      }
      try {
        await initializing;
        deps.postMessage({ type: 'ready' });
      } catch (error: unknown) {
        initializing = null;
        deps.postMessage({
          type: 'init-error',
          message: formatWorkerError(error),
        });
      }
      return;
    }

    if (!initialized) {
      deps.postMessage({
        type: 'error',
        id: request.id,
        message: 'O verificador WASM ainda não foi inicializado no worker.',
      });
      return;
    }

    try {
      if (request.type === 'verify') {
        const report = parseReport(
          deps.verifyAttestation(request.attestationJson, request.trustRootJson),
        );
        deps.postMessage({
          type: 'result',
          id: request.id,
          report,
        });
        return;
      }

      if (request.type === 'verify-ovb') {
        const bundleBytes = await readOvbBundleBytes(request.bundleBytes);
        if (!initialized) {
          return;
        }
        const trimmedTrustRoot = request.trustRootJson?.trim() ?? '';
        const trimmedLocale = request.locale?.trim() ?? '';
        let reportJson: string;
        if (trimmedLocale.length > 0 && deps.verifyOvbBundleWithLocale) {
          reportJson = deps.verifyOvbBundleWithLocale(bundleBytes, trimmedTrustRoot, trimmedLocale);
        } else if (deps.verifyOvbBundleWithTrustRoot) {
          reportJson = deps.verifyOvbBundleWithTrustRoot(bundleBytes, trimmedTrustRoot);
        } else if (deps.verifyOvbBundleWithLocale) {
          reportJson = deps.verifyOvbBundleWithLocale(
            bundleBytes,
            trimmedTrustRoot,
            trimmedLocale || 'pt-BR',
          );
        } else {
          throw new Error('Verificador de pacotes .ovb não está configurado no worker.');
        }
        const report = parseOvbReport(reportJson);
        deps.postMessage({
          type: 'ovb-result',
          id: request.id,
          report,
        });
        return;
      }

      if (request.type === 'tamper-ovb') {
        if (!deps.tamperOvbReceiptByte) {
          throw new Error('Simulador de adulteração .ovb não está configurado no worker.');
        }
        const bundleBytes = await readOvbBundleBytes(request.bundleBytes);
        if (!initialized) {
          return;
        }
        const tampered = deps.tamperOvbReceiptByte(bundleBytes, request.receiptIndex);
        const transfer = extractTransferableBuffers(tampered);
        const response: VerifyWorkerResponse = {
          type: 'tamper-result',
          id: request.id,
          bundleBytes: tampered,
        };
        if (transfer.length > 0) {
          deps.postMessage(response, transfer);
        } else {
          deps.postMessage(response);
        }
        return;
      }

      if (request.type === 'validate-trust-root') {
        if (!deps.validateTrustRoot) {
          throw new Error('Validador de raiz de confiança não está configurado no worker.');
        }
        const validation = parseTrustRootValidation(deps.validateTrustRoot(request.trustRootJson));
        deps.postMessage({
          type: 'trust-root-result',
          id: request.id,
          validation,
        });
        return;
      }

      if (request.type === 'gguf-stream-start') {
        if (!deps.createGgufStreamInspector) {
          throw new Error('Inspetor GGUF em streaming não está configurado no worker.');
        }
        releaseStream(request.id);
        const inspector = deps.createGgufStreamInspector();
        activeStreams.set(request.id, { inspector, totalBytes: request.totalBytes });
        deps.postMessage({
          type: 'gguf-stream-ack',
          id: request.id,
          bytesProcessed: 0,
          totalBytes: request.totalBytes,
        });
        return;
      }

      if (request.type === 'gguf-stream-chunk') {
        const entry = activeStreams.get(request.id);
        if (!entry) {
          throw new Error('Sessão de streaming GGUF não encontrada ou já encerrada.');
        }
        try {
          const bytesProcessed = entry.inspector.push_chunk(request.chunk);
          deps.postMessage({
            type: 'gguf-stream-ack',
            id: request.id,
            bytesProcessed,
            totalBytes: entry.totalBytes,
          });
        } catch (chunkError: unknown) {
          releaseStream(request.id);
          throw chunkError;
        }
        return;
      }

      if (request.type === 'gguf-stream-finish') {
        const entry = activeStreams.get(request.id);
        if (!entry) {
          throw new Error('Sessão de streaming GGUF não encontrada ou já encerrada.');
        }
        try {
          const inspection = parseGgufStreamInspection(entry.inspector.finalize_json());
          deps.postMessage({
            type: 'gguf-stream-result',
            id: request.id,
            inspection,
          });
        } finally {
          releaseStream(request.id);
        }
        return;
      }

      if (request.type === 'gguf-stream-cancel') {
        releaseStream(request.id);
        deps.postMessage({
          type: 'gguf-stream-cancelled',
          id: request.id,
        });
        return;
      }

      if (request.type === 'verify-gguf-attestation') {
        if (!deps.verifyGgufAttestationDigest) {
          throw new Error('Verificador de atestação GGUF não está configurado no worker.');
        }
        const report = parseGgufAttestationReport(
          deps.verifyGgufAttestationDigest(
            request.headerJson,
            request.modelDigestHex,
            request.modelBytes,
            request.attestationJson,
            request.trustRootJson,
          ),
        );
        deps.postMessage({
          type: 'gguf-attestation-result',
          id: request.id,
          report,
        });
        return;
      }

      if (request.type === 'inspect-gguf-prefix') {
        const safeTotal = Number.isFinite(request.totalFileBytes)
          ? Math.max(0, Math.floor(request.totalFileBytes))
          : request.prefixBytes.byteLength;
        let inspection = deps.inspectGgufPrefix
          ? parseGgufPrefixInspection(
              deps.inspectGgufPrefix(request.prefixBytes, BigInt(safeTotal)),
            )
          : inspectGgufPrefixBytes(request.prefixBytes, safeTotal, deps.sha256Hex);
        if (
          inspection.digest_hex === null &&
          request.fullFileInput !== undefined &&
          deps.sha256Hex &&
          safeTotal <= MAX_BROWSER_HASH_BYTES
        ) {
          const fullBytes = await readOvbBundleBytes(request.fullFileInput);
          if (!initialized) {
            return;
          }
          if (fullBytes.byteLength <= MAX_BROWSER_HASH_BYTES) {
            inspection = {
              ...inspection,
              inspection_scope: 'full_file',
              digest_hex: deps.sha256Hex(fullBytes),
            };
          }
        }
        deps.postMessage({
          type: 'gguf-prefix-result',
          id: request.id,
          inspection,
        });
      }
    } catch (error: unknown) {
      deps.postMessage({
        type: 'error',
        id: request.id,
        message: formatWorkerError(error),
      });
    }
  };
}

interface DedicatedWorkerScopeLike {
  postMessage(message: VerifyWorkerResponse, transfer?: Transferable[]): void;
  addEventListener(
    type: 'message',
    listener: (event: MessageEvent<VerifyWorkerRequest>) => void,
  ): void;
}

function getDedicatedWorkerScope(): DedicatedWorkerScopeLike | null {
  if (typeof self === 'undefined') return null;
  const candidate = self as unknown as Partial<DedicatedWorkerScopeLike> & {
    document?: unknown;
  };
  if (
    typeof candidate.document === 'undefined' &&
    typeof candidate.postMessage === 'function' &&
    typeof candidate.addEventListener === 'function'
  ) {
    return candidate as DedicatedWorkerScopeLike;
  }
  return null;
}

const workerScope = getDedicatedWorkerScope();
if (workerScope !== null) {
  const handleMessage = createVerifyWorkerHandler({
    initWasm: () => initVerifyGlue(),
    verifyAttestation: verify_attestation,
    verifyOvbBundleWithTrustRoot: verify_ovb_bundle_with_trust_root,
    verifyOvbBundleWithLocale: verify_ovb_bundle_with_locale,
    tamperOvbReceiptByte: tamper_ovb_receipt_byte,
    validateTrustRoot: validate_trust_root,
    createGgufStreamInspector: () => new GgufStreamInspector(),
    verifyGgufAttestationDigest: verify_gguf_attestation_digest,
    sha256Hex: sha256_hex,
    postMessage: (message, transfer) => {
      if (transfer && transfer.length > 0) {
        workerScope.postMessage(message, transfer);
      } else {
        workerScope.postMessage(message);
      }
    },
  });

  workerScope.addEventListener('message', (event: MessageEvent<VerifyWorkerRequest>) => {
    void handleMessage(event.data);
  });
}
