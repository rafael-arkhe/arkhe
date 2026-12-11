/**
 * Contrato partilhado entre `verify-adapter.ts` (thread principal) e
 * `verify-worker.ts` (Web Worker dedicado).
 *
 * Não importa `arkhe-verify-wasm`: existe apenas para evitar importações
 * circulares entre o adaptador e o worker, mantendo `parseReport` e os tipos
 * de mensagens sincronizados entre ambos os lados da fronteira `postMessage`.
 */

/** O relatório que `verify_attestation` devolve, já interpretado. */
export interface AttestationReport {
  ok: boolean;
  sha256: boolean;
  signature: boolean;
  inclusion: boolean;
  quorum: boolean;
  error: string | null;
}

/** O resultado da validação de um trust root delegada ao `TrustRoot::parse` em WASM. */
export interface TrustRootValidation {
  ok: boolean;
  keyCount: number;
  fingerprints: string[];
  error: string | null;
}

/** Mensagens enviadas da thread principal para o worker de verificação. */
export type VerifyWorkerRequest =
  | { type: 'init' }
  | {
      type: 'verify';
      id: number;
      attestationJson: string;
      trustRootJson: string;
    }
  | {
      type: 'validate-trust-root';
      id: number;
      trustRootJson: string;
    };

/** Mensagens devolvidas pelo worker de verificação para a thread principal. */
export type VerifyWorkerResponse =
  | { type: 'ready' }
  | { type: 'init-error'; message: string }
  | { type: 'result'; id: number; report: AttestationReport }
  | { type: 'trust-root-result'; id: number; validation: TrustRootValidation }
  | { type: 'error'; id: number; message: string };

/**
 * Interpreta o relatório JSON.
 *
 * O crate garante a forma do relatório, mas isto é uma fronteira com um
 * módulo compilado: os campos são estreitados em vez de assumidos, para que
 * uma divergência apareça como campo `false` — e não como um objecto com
 * campos `undefined` a propagar-se pela UI.
 */
export function parseReport(reportJson: string): AttestationReport {
  const value = JSON.parse(reportJson) as Partial<Record<keyof AttestationReport, unknown>>;
  return {
    ok: value.ok === true,
    sha256: value.sha256 === true,
    signature: value.signature === true,
    inclusion: value.inclusion === true,
    quorum: value.quorum === true,
    error: typeof value.error === 'string' ? value.error : null,
  };
}

/** Interpreta o relatório JSON devolvido por `validate_trust_root`. */
export function parseTrustRootValidation(validationJson: string): TrustRootValidation {
  const value = JSON.parse(validationJson) as Partial<{
    ok: unknown;
    key_count: unknown;
    fingerprints: unknown;
    error: unknown;
  }>;
  return {
    ok: value.ok === true,
    keyCount:
      typeof value.key_count === 'number' && Number.isFinite(value.key_count) ? value.key_count : 0,
    fingerprints: Array.isArray(value.fingerprints)
      ? value.fingerprints.filter((item): item is string => typeof item === 'string')
      : [],
    error: typeof value.error === 'string' ? value.error : null,
  };
}

/** Converte um erro arbitrário numa mensagem legível para atravessar `postMessage`. */
export function formatWorkerError(error: unknown): string {
  if (error instanceof Error) {
    return error.message || error.name;
  }
  if (typeof error === 'string') {
    return error;
  }
  return String(error);
}
