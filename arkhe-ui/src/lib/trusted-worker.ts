/**
 * Fábrica canônica de Web Workers de verificação sob política `TrustedScriptURL`.
 *
 * Centraliza a criação de workers de `verify-worker.ts` sob a política nomeada
 * `arkhe-verify-worker` (Trusted Types) com allowlist estrita `same-origin`,
 * aplicando a mesma validação fail-closed em webviews sem suporte à API
 * Trusted Types.
 */
import verifyWorkerUrl from '../app/verify-worker.ts?worker&url';

export const VERIFY_WORKER_POLICY_NAME = 'arkhe-verify-worker';

const ALLOWED_PROTOCOLS = new Set(['http:', 'https:', 'tauri:']);
const ALLOWED_WORKER_PATH_PATTERN = /(?:^|\/)verify-worker(?:-[A-Za-z0-9_-]+)?\.(?:js|ts)$/;

export interface TrustedScriptURLLike {
  toString(): string;
}

interface TrustedTypePolicyLike {
  readonly name: string;
  createScriptURL(input: string): TrustedScriptURLLike | string;
}

interface TrustedTypePolicyFactoryLike {
  createPolicy(
    policyName: string,
    policyOptions: { createScriptURL: (input: string) => string },
  ): TrustedTypePolicyLike;
}

const policyCache = new WeakMap<TrustedTypePolicyFactoryLike, TrustedTypePolicyLike>();
let scopedBaseOrigin: string | undefined;

function getTrustedTypesFactory(): TrustedTypePolicyFactoryLike | undefined {
  const candidate = (globalThis as { trustedTypes?: unknown }).trustedTypes;
  if (
    typeof candidate === 'object' &&
    candidate !== null &&
    'createPolicy' in candidate &&
    typeof (candidate as TrustedTypePolicyFactoryLike).createPolicy === 'function'
  ) {
    return candidate as TrustedTypePolicyFactoryLike;
  }
  return undefined;
}

function resolveBaseUrl(baseOriginOverride?: string): URL {
  const rawBase = baseOriginOverride ?? scopedBaseOrigin ?? globalThis.location?.href;
  if (!rawBase || typeof rawBase !== 'string') {
    throw new TypeError(
      'Origem base indisponível para validar a URL do Web Worker sob política same-origin.',
    );
  }
  const parsedBase = new URL(rawBase);
  if (!ALLOWED_PROTOCOLS.has(parsedBase.protocol) || parsedBase.origin === 'null') {
    throw new TypeError(`Origem base não permitida para o Web Worker: ${parsedBase.origin}`);
  }
  return parsedBase;
}

/**
 * Valida que a URL candidata do worker é estritamente `same-origin` e aponta
 * para o script canônico `verify-worker.{js,ts}` (ou variante com hash de build).
 * Lança `TypeError` em qualquer violação (fail-closed).
 */
function validateVerifyWorkerScriptUrl(input: string, baseOriginOverride?: string): string {
  const trimmed = typeof input === 'string' ? input.trim() : '';
  if (!trimmed) {
    throw new TypeError('URL do Web Worker não pode ser vazia.');
  }

  const baseUrl = resolveBaseUrl(baseOriginOverride);
  let parsed: URL;
  try {
    parsed = new URL(trimmed, baseUrl);
  } catch {
    throw new TypeError(`URL inválida para o Web Worker: ${trimmed}`);
  }

  if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
    throw new TypeError(`Protocolo não permitido para o Web Worker: ${parsed.protocol}`);
  }

  if (parsed.origin === 'null' || parsed.origin !== baseUrl.origin) {
    throw new TypeError(
      `Origem externa rejeitada pela política ${VERIFY_WORKER_POLICY_NAME}: ${parsed.origin}`,
    );
  }

  if (!ALLOWED_WORKER_PATH_PATTERN.test(parsed.pathname)) {
    throw new TypeError(
      `Caminho de script rejeitado pela política ${VERIFY_WORKER_POLICY_NAME}: ${parsed.pathname}`,
    );
  }

  return parsed.href;
}

function getOrCreateVerifyWorkerPolicy(
  factory: TrustedTypePolicyFactoryLike,
): TrustedTypePolicyLike {
  const cached = policyCache.get(factory);
  if (cached) {
    return cached;
  }
  const policy = factory.createPolicy(VERIFY_WORKER_POLICY_NAME, {
    createScriptURL: (input: string) => validateVerifyWorkerScriptUrl(input),
  });
  policyCache.set(factory, policy);
  return policy;
}

/**
 * Resolve e valida uma URL de script de worker através da política nomeada
 * `arkhe-verify-worker` (ou pela mesma allowlist `same-origin` quando a API
 * Trusted Types não está disponível na webview).
 */
export function resolveVerifyWorkerScriptUrl(
  rawUrl: string | URL,
  baseOrigin?: string,
): TrustedScriptURLLike | string {
  const serialized = rawUrl instanceof URL ? rawUrl.href : rawUrl;
  const factory = getTrustedTypesFactory();
  if (!factory) {
    return validateVerifyWorkerScriptUrl(serialized, baseOrigin);
  }

  const policy = getOrCreateVerifyWorkerPolicy(factory);
  const previousBaseOrigin = scopedBaseOrigin;
  scopedBaseOrigin = baseOrigin;
  try {
    return policy.createScriptURL(serialized);
  } finally {
    scopedBaseOrigin = previousBaseOrigin;
  }
}

export interface CreateVerifyWorkerOptions {
  /** Mensagem de erro personalizada quando `Worker` não está disponível no ambiente. */
  unavailableMessage?: string;
}

/**
 * Instancia o Web Worker de verificação (`verify-worker.ts`) como módulo ES
 * protegido pela política `TrustedScriptURL` `arkhe-verify-worker`.
 */
export function createVerifyWorker(options: CreateVerifyWorkerOptions = {}): Worker {
  if (typeof Worker === 'undefined') {
    throw new Error(
      options.unavailableMessage ??
        'Web Workers não estão disponíveis neste ambiente; não é possível inicializar o verificador WASM.',
    );
  }

  const trustedScriptUrl = resolveVerifyWorkerScriptUrl(verifyWorkerUrl);
  return new Worker(trustedScriptUrl as unknown as string, {
    type: 'module',
  });
}
