/**
 * Web Worker dedicado para verificação de atestações via `arkhe-verify-wasm`.
 *
 * Juntamente com `verify-adapter.ts`, é um dos dois únicos módulos de `arkhe-ui`
 * que importam `arkhe-verify-wasm`. Executa a inicialização do WASM e
 * `verify_attestation` fora da thread principal da UI, devolvendo respostas
 * tipadas correlacionadas por ID numérico de pedido.
 */
import initVerifyGlue, {
  validate_trust_root,
  verify_attestation,
} from '../../../safe-core-monorepo/crates/arkhe-verify-wasm/pkg-web/arkhe_verify_wasm.js';
import {
  formatWorkerError,
  parseReport,
  parseTrustRootValidation,
  type VerifyWorkerRequest,
  type VerifyWorkerResponse,
} from './verify-protocol';

export interface VerifyWorkerDependencies {
  initWasm: () => Promise<unknown>;
  verifyAttestation: (attestationJson: string, trustRootJson: string) => string;
  validateTrustRoot?: (trustRootJson: string) => string;
  postMessage: (message: VerifyWorkerResponse) => void;
}

/**
 * Cria o manipulador de mensagens do worker com dependências injectáveis
 * (usado pelo próprio worker em runtime e directamente pelos testes unitários).
 */
export function createVerifyWorkerHandler(
  deps: VerifyWorkerDependencies,
): (request: VerifyWorkerRequest) => Promise<void> {
  let initialized = false;
  let initializing: Promise<void> | null = null;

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

    if (request.type === 'validate-trust-root') {
      try {
        const validateFn = deps.validateTrustRoot ?? validate_trust_root;
        const validation = parseTrustRootValidation(validateFn(request.trustRootJson));
        deps.postMessage({
          type: 'trust-root-result',
          id: request.id,
          validation,
        });
      } catch (error: unknown) {
        deps.postMessage({
          type: 'error',
          id: request.id,
          message: formatWorkerError(error),
        });
      }
      return;
    }

    try {
      const report = parseReport(
        deps.verifyAttestation(request.attestationJson, request.trustRootJson),
      );
      deps.postMessage({
        type: 'result',
        id: request.id,
        report,
      });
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
  postMessage(message: VerifyWorkerResponse): void;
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
    validateTrustRoot: validate_trust_root,
    postMessage: (message) => workerScope.postMessage(message),
  });

  workerScope.addEventListener('message', (event: MessageEvent<VerifyWorkerRequest>) => {
    void handleMessage(event.data);
  });
}
