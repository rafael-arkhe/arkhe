/**
 * Mapeador de erros em linguagem clara para o idioma ativo (padrão `pt-BR`).
 *
 * Classifica mensagens técnicas vindas dos adaptadores (`gguf-adapter`,
 * `updater-adapter` e `verify-adapter`) e códigos estáveis do backend Tauri
 * (`[ARKHE_GGUF_*]`) num resumo acionável no idioma ativo, numa sugestão de
 * resolução e no texto técnico original preservado para o painel colapsável
 * "Detalhes técnicos".
 */
import { PT_BR } from '../i18n/pt-BR';
import type { MessageCatalog } from '../i18n/types';

export type WasmErrorCategory = 'wasm-fetch-failed' | 'wasm-unsupported' | 'wasm-unknown';

export type VerificationErrorCategory =
  | 'verify-malformed-json'
  | 'verify-sha256-mismatch'
  | 'verify-invalid-signature'
  | 'verify-invalid-inclusion'
  | 'verify-insufficient-quorum'
  | 'verify-unknown';

export type OvbErrorCategory =
  | 'ovb-file-empty'
  | 'ovb-file-too-large'
  | 'ovb-invalid-archive'
  | 'ovb-read-failed'
  | 'ovb-tamper-failed'
  | 'ovb-worker-crash'
  | 'ovb-worker-timeout'
  | 'ovb-cancelled'
  | 'ovb-unknown';

export type GgufErrorCategory =
  | 'gguf-file-not-found'
  | 'gguf-permission-denied'
  | 'gguf-not-regular-file'
  | 'gguf-file-too-large'
  | 'gguf-invalid-trust-root'
  | 'gguf-invalid-header'
  | 'gguf-unexpected-shape'
  | 'gguf-unknown';

export type UpdateErrorCategory =
  | 'updater-network-timeout'
  | 'updater-unsupported-platform'
  | 'updater-invalid-manifest'
  | 'updater-unexpected-shape'
  | 'updater-unknown';

export type ErrorCategory =
  | WasmErrorCategory
  | VerificationErrorCategory
  | OvbErrorCategory
  | GgufErrorCategory
  | UpdateErrorCategory;

export interface MappedError<C extends ErrorCategory = ErrorCategory> {
  category: C;
  summary: string;
  hint: string;
  rawDetail: string;
}

function normalizeRawError(error: unknown, catalog: MessageCatalog): string {
  const raw =
    error instanceof Error
      ? error.message
      : typeof error === 'string'
        ? error
        : error == null
          ? ''
          : String(error);
  const trimmed = raw.trim();
  return trimmed === '' ? catalog.errors.fallbackDetail : trimmed;
}

export function mapWasmLoadError(
  error: unknown,
  catalog: MessageCatalog = PT_BR,
): MappedError<WasmErrorCategory> {
  const rawDetail = normalizeRawError(error, catalog);
  const lower = rawDetail.toLowerCase();

  if (
    lower.includes('fetch') ||
    lower.includes('http ') ||
    lower.includes('404') ||
    lower.includes('network') ||
    lower.includes('rede') ||
    lower.includes('timeout')
  ) {
    return {
      category: 'wasm-fetch-failed',
      summary: catalog.errors.wasm.fetchFailed.summary,
      hint: catalog.errors.wasm.fetchFailed.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('webassembly') ||
    lower.includes('wasm') ||
    lower.includes('compile') ||
    lower.includes('instantiate') ||
    lower.includes('magic word')
  ) {
    return {
      category: 'wasm-unsupported',
      summary: catalog.errors.wasm.unsupported.summary,
      hint: catalog.errors.wasm.unsupported.hint,
      rawDetail,
    };
  }

  return {
    category: 'wasm-unknown',
    summary: catalog.errors.wasm.unknown.summary,
    hint: catalog.errors.wasm.unknown.hint,
    rawDetail,
  };
}

export function mapVerificationError(
  error: unknown,
  catalog: MessageCatalog = PT_BR,
): MappedError<VerificationErrorCategory> {
  const rawDetail = normalizeRawError(error, catalog);
  const lower = rawDetail.toLowerCase();

  if (
    lower.includes('json') ||
    lower.includes('syntax') ||
    lower.includes('parse') ||
    lower.includes('unexpected token') ||
    lower.includes('eof') ||
    lower.includes('missing field')
  ) {
    return {
      category: 'verify-malformed-json',
      summary: catalog.errors.verification.malformedJson.summary,
      hint: catalog.errors.verification.malformedJson.hint,
      rawDetail,
    };
  }

  if (lower.includes('sha256') || lower.includes('sha-256') || lower.includes('digest')) {
    return {
      category: 'verify-sha256-mismatch',
      summary: catalog.errors.verification.sha256Mismatch.summary,
      hint: catalog.errors.verification.sha256Mismatch.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('signature') ||
    lower.includes('assinatura') ||
    lower.includes('ed25519') ||
    lower.includes('trust root') ||
    lower.includes('raiz de confiança') ||
    lower.includes('untrusted') ||
    lower.includes('signer')
  ) {
    return {
      category: 'verify-invalid-signature',
      summary: catalog.errors.verification.invalidSignature.summary,
      hint: catalog.errors.verification.invalidSignature.hint,
      rawDetail,
    };
  }

  if (lower.includes('merkle') || lower.includes('inclusion') || lower.includes('inclusão')) {
    return {
      category: 'verify-invalid-inclusion',
      summary: catalog.errors.verification.invalidInclusion.summary,
      hint: catalog.errors.verification.invalidInclusion.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('quorum') ||
    lower.includes('quórum') ||
    lower.includes('witness') ||
    lower.includes('testemunha')
  ) {
    return {
      category: 'verify-insufficient-quorum',
      summary: catalog.errors.verification.insufficientQuorum.summary,
      hint: catalog.errors.verification.insufficientQuorum.hint,
      rawDetail,
    };
  }

  return {
    category: 'verify-unknown',
    summary: catalog.errors.verification.unknown.summary,
    hint: catalog.errors.verification.unknown.hint,
    rawDetail,
  };
}

function getWorkerErrorCode(error: unknown): string | null {
  if (typeof error === 'object' && error !== null && 'code' in error) {
    const code = (error as { code?: unknown }).code;
    return typeof code === 'string' ? code : null;
  }
  return null;
}

export function mapOvbError(
  error: unknown,
  catalog: MessageCatalog = PT_BR,
): MappedError<OvbErrorCategory> {
  const rawDetail = normalizeRawError(error, catalog);
  const lower = rawDetail.toLowerCase();
  const workerCode = getWorkerErrorCode(error);

  if (
    workerCode === 'worker-aborted' ||
    (error instanceof Error && error.name === 'AbortError') ||
    lower.includes('aborterror') ||
    lower.includes('cancelada') ||
    lower.includes('cancelled') ||
    lower.includes('canceled') ||
    lower.includes('aborted')
  ) {
    return {
      category: 'ovb-cancelled',
      summary: catalog.errors.ovb.cancelled.summary,
      hint: catalog.errors.ovb.cancelled.hint,
      rawDetail,
    };
  }

  if (
    workerCode === 'worker-timeout' ||
    lower.includes('timeout') ||
    lower.includes('timed out') ||
    lower.includes('tempo limite')
  ) {
    return {
      category: 'ovb-worker-timeout',
      summary: catalog.errors.ovb.workerTimeout.summary,
      hint: catalog.errors.ovb.workerTimeout.hint,
      rawDetail,
    };
  }

  if (
    workerCode === 'worker-crash' ||
    workerCode === 'worker-circuit-open' ||
    workerCode === 'worker-disposed' ||
    lower.includes('web worker') ||
    lower.includes('worker') ||
    lower.includes('sigsegv') ||
    lower.includes('crashed') ||
    lower.includes('messageerror') ||
    lower.includes('desserializar') ||
    lower.includes('disjuntor') ||
    lower.includes('circuit') ||
    lower.includes('falhas repetidas') ||
    lower.includes('foi encerrado')
  ) {
    return {
      category: 'ovb-worker-crash',
      summary: catalog.errors.ovb.workerCrash.summary,
      hint: catalog.errors.ovb.workerCrash.hint,
      rawDetail,
    };
  }

  const isAbortError = error instanceof Error && error.name === 'AbortError';
  if (
    isAbortError ||
    lower.includes('[err_worker_aborted]') ||
    lower.includes('aborterror') ||
    lower.includes('verificação cancelada') ||
    lower.includes('verification cancelled') ||
    lower.includes('verification canceled') ||
    lower.includes('cancelled by the user') ||
    lower.includes('canceled by the user')
  ) {
    return {
      category: 'ovb-cancelled',
      summary: catalog.errors.ovb.cancelled.summary,
      hint: catalog.errors.ovb.cancelled.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('[err_worker_timeout]') ||
    lower.includes('timed out') ||
    lower.includes('timeout') ||
    lower.includes('time limit') ||
    lower.includes('tempo limite') ||
    lower.includes('tempo esgotado')
  ) {
    return {
      category: 'ovb-worker-timeout',
      summary: catalog.errors.ovb.workerTimeout.summary,
      hint: catalog.errors.ovb.workerTimeout.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('[err_worker_crash]') ||
    lower.includes('web worker') ||
    lower.includes('worker') ||
    lower.includes('wasm') ||
    lower.includes('webassembly') ||
    lower.includes('unreachable') ||
    lower.includes('out of memory') ||
    lower.includes('messageerror')
  ) {
    return {
      category: 'ovb-worker-crash',
      summary: catalog.errors.ovb.workerCrash.summary,
      hint: catalog.errors.ovb.workerCrash.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('empty file') ||
    lower.includes('0 bytes') ||
    lower.includes('arquivo vazio') ||
    lower.includes('ficheiro vazio') ||
    lower.includes('está vazio')
  ) {
    return {
      category: 'ovb-file-empty',
      summary: catalog.errors.ovb.fileEmpty.summary,
      hint: catalog.errors.ovb.fileEmpty.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('file too large') ||
    lower.includes('32 mb') ||
    lower.includes('exceeds') ||
    lower.includes('excede o limite')
  ) {
    return {
      category: 'ovb-file-too-large',
      summary: catalog.errors.ovb.fileTooLarge.summary,
      hint: catalog.errors.ovb.fileTooLarge.hint,
      rawDetail,
    };
  }

  if (lower.includes('tamper') || lower.includes('adulterar')) {
    return {
      category: 'ovb-tamper-failed',
      summary: catalog.errors.ovb.tamperFailed.summary,
      hint: catalog.errors.ovb.tamperFailed.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('zip') ||
    lower.includes('central directory') ||
    lower.includes('archive') ||
    lower.includes('cbor') ||
    lower.includes('manifest') ||
    lower.includes('corrupt') ||
    lower.includes('corrompid') ||
    lower.includes('invalid .ovb') ||
    lower.includes('not a valid .ovb') ||
    lower.includes('magic')
  ) {
    return {
      category: 'ovb-invalid-archive',
      summary: catalog.errors.ovb.invalidArchive.summary,
      hint: catalog.errors.ovb.invalidArchive.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('notreadable') ||
    lower.includes('failed to read') ||
    lower.includes('could not read') ||
    lower.includes('não foi possível ler') ||
    lower.includes('arraybuffer') ||
    lower.includes('permission denied')
  ) {
    return {
      category: 'ovb-read-failed',
      summary: catalog.errors.ovb.readFailed.summary,
      hint: catalog.errors.ovb.readFailed.hint,
      rawDetail,
    };
  }

  return {
    category: 'ovb-unknown',
    summary: catalog.errors.ovb.unknown.summary,
    hint: catalog.errors.ovb.unknown.hint,
    rawDetail,
  };
}

export function mapGgufError(
  error: unknown,
  catalog: MessageCatalog = PT_BR,
): MappedError<GgufErrorCategory> {
  const rawDetail = normalizeRawError(error, catalog);
  const lower = rawDetail.toLowerCase();

  // 1. Códigos estáveis emitidos pelo backend Tauri (`src-tauri/src/lib.rs`).
  if (lower.includes('[arkhe_gguf_unexpected_shape]')) {
    return {
      category: 'gguf-unexpected-shape',
      summary: catalog.errors.gguf.unexpectedShape.summary,
      hint: catalog.errors.gguf.unexpectedShape.hint,
      rawDetail,
    };
  }

  if (lower.includes('[arkhe_gguf_file_not_found]')) {
    return {
      category: 'gguf-file-not-found',
      summary: catalog.errors.gguf.fileNotFound.summary,
      hint: catalog.errors.gguf.fileNotFound.hint,
      rawDetail,
    };
  }

  if (lower.includes('[arkhe_gguf_permission_denied]')) {
    return {
      category: 'gguf-permission-denied',
      summary: catalog.errors.gguf.permissionDenied.summary,
      hint: catalog.errors.gguf.permissionDenied.hint,
      rawDetail,
    };
  }

  if (lower.includes('[arkhe_gguf_not_regular_file]')) {
    return {
      category: 'gguf-not-regular-file',
      summary: catalog.errors.gguf.notRegularFile.summary,
      hint: catalog.errors.gguf.notRegularFile.hint,
      rawDetail,
    };
  }

  if (lower.includes('[arkhe_gguf_file_too_large]')) {
    return {
      category: 'gguf-file-too-large',
      summary: catalog.errors.gguf.fileTooLarge.summary,
      hint: catalog.errors.gguf.fileTooLarge.hint,
      rawDetail,
    };
  }

  if (lower.includes('[arkhe_gguf_invalid_trust_root]')) {
    return {
      category: 'gguf-invalid-trust-root',
      summary: catalog.errors.gguf.invalidTrustRoot.summary,
      hint: catalog.errors.gguf.invalidTrustRoot.hint,
      rawDetail,
    };
  }

  if (lower.includes('[arkhe_gguf_invalid_header]')) {
    return {
      category: 'gguf-invalid-header',
      summary: catalog.errors.gguf.invalidHeader.summary,
      hint: catalog.errors.gguf.invalidHeader.hint,
      rawDetail,
    };
  }

  // 2. Classificação heurística para mensagens legadas ou de SO.
  if (
    lower.includes('forma declarada') ||
    lower.includes('forma esperada') ||
    lower.includes('unexpected shape') ||
    lower.includes('declared shape')
  ) {
    return {
      category: 'gguf-unexpected-shape',
      summary: catalog.errors.gguf.unexpectedShape.summary,
      hint: catalog.errors.gguf.unexpectedShape.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('enoent') ||
    lower.includes('no such file') ||
    lower.includes('not found') ||
    lower.includes('não consegue encontrar') ||
    lower.includes('os error 2') ||
    lower.includes('os error 3')
  ) {
    return {
      category: 'gguf-file-not-found',
      summary: catalog.errors.gguf.fileNotFound.summary,
      hint: catalog.errors.gguf.fileNotFound.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('eacces') ||
    lower.includes('eperm') ||
    lower.includes('permission denied') ||
    lower.includes('acesso negado') ||
    lower.includes('os error 5') ||
    lower.includes('os error 13')
  ) {
    return {
      category: 'gguf-permission-denied',
      summary: catalog.errors.gguf.permissionDenied.summary,
      hint: catalog.errors.gguf.permissionDenied.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('não é um arquivo regular') ||
    lower.includes('não é um ficheiro regular') ||
    lower.includes('not a regular file') ||
    lower.includes('is a directory')
  ) {
    return {
      category: 'gguf-not-regular-file',
      summary: catalog.errors.gguf.notRegularFile.summary,
      hint: catalog.errors.gguf.notRegularFile.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('excede o limite') ||
    lower.includes('exceeds the') ||
    lower.includes('file too large')
  ) {
    return {
      category: 'gguf-file-too-large',
      summary: catalog.errors.gguf.fileTooLarge.summary,
      hint: catalog.errors.gguf.fileTooLarge.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('raiz de confiança') ||
    lower.includes('trust_root') ||
    lower.includes('trust root')
  ) {
    return {
      category: 'gguf-invalid-trust-root',
      summary: catalog.errors.gguf.invalidTrustRoot.summary,
      hint: catalog.errors.gguf.invalidTrustRoot.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('magic') ||
    lower.includes('gguf') ||
    lower.includes('header') ||
    lower.includes('cabeçalho') ||
    lower.includes('truncat') ||
    lower.includes('truncad')
  ) {
    return {
      category: 'gguf-invalid-header',
      summary: catalog.errors.gguf.invalidHeader.summary,
      hint: catalog.errors.gguf.invalidHeader.hint,
      rawDetail,
    };
  }

  return {
    category: 'gguf-unknown',
    summary: catalog.errors.gguf.unknown.summary,
    hint: catalog.errors.gguf.unknown.hint,
    rawDetail,
  };
}

export function mapUpdateError(
  error: unknown,
  catalog: MessageCatalog = PT_BR,
): MappedError<UpdateErrorCategory> {
  const rawDetail = normalizeRawError(error, catalog);
  const lower = rawDetail.toLowerCase();

  if (
    lower.includes('forma declarada') ||
    lower.includes('forma esperada') ||
    lower.includes('unexpected shape') ||
    lower.includes('declared shape')
  ) {
    return {
      category: 'updater-unexpected-shape',
      summary: catalog.errors.updater.unexpectedShape.summary,
      hint: catalog.errors.updater.unexpectedShape.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('assetnotfound') ||
    lower.includes('no update asset matched target') ||
    lower.includes('matched target') ||
    lower.includes('unsupported platform')
  ) {
    return {
      category: 'updater-unsupported-platform',
      summary: catalog.errors.updater.unsupportedPlatform.summary,
      hint: catalog.errors.updater.unsupportedPlatform.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('timeout') ||
    lower.includes('timed out') ||
    lower.includes('tempo limite') ||
    lower.includes('relay') ||
    lower.includes('failed to get events') ||
    lower.includes('network') ||
    lower.includes('connection') ||
    lower.includes('dns') ||
    lower.includes('unreachable') ||
    lower.includes('offline')
  ) {
    return {
      category: 'updater-network-timeout',
      summary: catalog.errors.updater.networkTimeout.summary,
      hint: catalog.errors.updater.networkTimeout.hint,
      rawDetail,
    };
  }

  if (
    lower.includes('manifest') ||
    lower.includes('manifesto') ||
    lower.includes('signature') ||
    lower.includes('invalid json') ||
    lower.includes('deserialize')
  ) {
    return {
      category: 'updater-invalid-manifest',
      summary: catalog.errors.updater.invalidManifest.summary,
      hint: catalog.errors.updater.invalidManifest.hint,
      rawDetail,
    };
  }

  return {
    category: 'updater-unknown',
    summary: catalog.errors.updater.unknown.summary,
    hint: catalog.errors.updater.unknown.hint,
    rawDetail,
  };
}
