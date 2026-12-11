/**
 * Contrato partilhado entre `verify-adapter.ts` (thread principal) e
 * `verify-worker.ts` (Web Worker dedicado).
 *
 * Não importa `arkhe-verify-wasm`: existe apenas para evitar importações
 * circulares entre o adaptador e o worker, mantendo `parseReport` e os tipos
 * de mensagens sincronizados entre ambos os lados da fronteira `postMessage`.
 */

/** Suíte criptográfica suportada pelo verificador WASM. */
export type CryptoSuite = 'v1-classic' | 'v2-pqc';

/** O relatório que `verify_attestation` devolve, já interpretado. */
export interface AttestationReport {
  suite?: CryptoSuite;
  ok: boolean;
  sha256: boolean;
  signature: boolean;
  inclusion: boolean;
  quorum: boolean;
  consistency?: boolean | null;
  set?: boolean | null;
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
    };

/** Mensagens devolvidas pelo worker de verificação para a thread principal. */
export type VerifyWorkerResponse =
  | { type: 'ready' }
  | { type: 'init-error'; message: string }
  | { type: 'result'; id: number; report: AttestationReport }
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
  const suiteValid =
    value.suite === undefined || value.suite === 'v1-classic' || value.suite === 'v2-pqc';
  const suite: CryptoSuite = value.suite === 'v2-pqc' ? 'v2-pqc' : 'v1-classic';
  const consistency = typeof value.consistency === 'boolean' ? value.consistency : null;
  const set = typeof value.set === 'boolean' ? value.set : null;
  return {
    suite,
    ok: suiteValid && value.ok === true,
    sha256: value.sha256 === true,
    signature: value.signature === true,
    inclusion: value.inclusion === true,
    quorum: value.quorum === true,
    consistency,
    set,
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
