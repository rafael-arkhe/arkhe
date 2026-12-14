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
import type { ErrorMessageEntry, MessageCatalog } from '../i18n/types';
import { getErrorDocsUrl } from './docs-links';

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
  docsUrl?: string;
}

function buildMappedError<C extends ErrorCategory>(
  category: C,
  entry: ErrorMessageEntry,
  rawDetail: string,
): MappedError<C> {
  return {
    category,
    summary: entry.summary,
    hint: entry.hint,
    rawDetail,
    docsUrl: getErrorDocsUrl(category),
  };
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
    return buildMappedError('wasm-fetch-failed', catalog.errors.wasm.fetchFailed, rawDetail);
  }

  if (
    lower.includes('webassembly') ||
    lower.includes('wasm') ||
    lower.includes('compile') ||
    lower.includes('instantiate') ||
    lower.includes('magic word')
  ) {
    return buildMappedError('wasm-unsupported', catalog.errors.wasm.unsupported, rawDetail);
  }

  return buildMappedError('wasm-unknown', catalog.errors.wasm.unknown, rawDetail);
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
    return buildMappedError(
      'verify-malformed-json',
      catalog.errors.verification.malformedJson,
      rawDetail,
    );
  }

  if (lower.includes('sha256') || lower.includes('sha-256') || lower.includes('digest')) {
    return buildMappedError(
      'verify-sha256-mismatch',
      catalog.errors.verification.sha256Mismatch,
      rawDetail,
    );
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
    return buildMappedError(
      'verify-invalid-signature',
      catalog.errors.verification.invalidSignature,
      rawDetail,
    );
  }

  if (lower.includes('merkle') || lower.includes('inclusion') || lower.includes('inclusão')) {
    return buildMappedError(
      'verify-invalid-inclusion',
      catalog.errors.verification.invalidInclusion,
      rawDetail,
    );
  }

  if (
    lower.includes('quorum') ||
    lower.includes('quórum') ||
    lower.includes('witness') ||
    lower.includes('testemunha')
  ) {
    return buildMappedError(
      'verify-insufficient-quorum',
      catalog.errors.verification.insufficientQuorum,
      rawDetail,
    );
  }

  return buildMappedError('verify-unknown', catalog.errors.verification.unknown, rawDetail);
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
    lower.includes('[err_worker_aborted]') ||
    lower.includes('aborterror') ||
    lower.includes('verificação cancelada') ||
    lower.includes('verification cancelled') ||
    lower.includes('verification canceled') ||
    lower.includes('cancelled by the user') ||
    lower.includes('canceled by the user') ||
    lower.includes('cancelada') ||
    lower.includes('cancelled') ||
    lower.includes('canceled') ||
    lower.includes('aborted')
  ) {
    return buildMappedError('ovb-cancelled', catalog.errors.ovb.cancelled, rawDetail);
  }

  if (
    workerCode === 'worker-timeout' ||
    lower.includes('[err_worker_timeout]') ||
    lower.includes('timeout') ||
    lower.includes('timed out') ||
    lower.includes('time limit') ||
    lower.includes('tempo limite') ||
    lower.includes('tempo esgotado')
  ) {
    return buildMappedError('ovb-worker-timeout', catalog.errors.ovb.workerTimeout, rawDetail);
  }

  if (
    workerCode === 'worker-crash' ||
    workerCode === 'worker-circuit-open' ||
    workerCode === 'worker-disposed' ||
    lower.includes('[err_worker_crash]') ||
    lower.includes('web worker') ||
    lower.includes('worker') ||
    lower.includes('sigsegv') ||
    lower.includes('crashed') ||
    lower.includes('wasm') ||
    lower.includes('webassembly') ||
    lower.includes('unreachable') ||
    lower.includes('out of memory') ||
    lower.includes('messageerror') ||
    lower.includes('desserializar') ||
    lower.includes('disjuntor') ||
    lower.includes('circuit') ||
    lower.includes('falhas repetidas') ||
    lower.includes('foi encerrado')
  ) {
    return buildMappedError('ovb-worker-crash', catalog.errors.ovb.workerCrash, rawDetail);
  }

  if (
    lower.includes('empty file') ||
    lower.includes('0 bytes') ||
    lower.includes('arquivo vazio') ||
    lower.includes('ficheiro vazio') ||
    lower.includes('está vazio')
  ) {
    return buildMappedError('ovb-file-empty', catalog.errors.ovb.fileEmpty, rawDetail);
  }

  if (
    lower.includes('file too large') ||
    lower.includes('32 mb') ||
    lower.includes('exceeds') ||
    lower.includes('excede o limite')
  ) {
    return buildMappedError('ovb-file-too-large', catalog.errors.ovb.fileTooLarge, rawDetail);
  }

  if (lower.includes('tamper') || lower.includes('adulterar')) {
    return buildMappedError('ovb-tamper-failed', catalog.errors.ovb.tamperFailed, rawDetail);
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
    return buildMappedError('ovb-invalid-archive', catalog.errors.ovb.invalidArchive, rawDetail);
  }

  if (
    lower.includes('notreadable') ||
    lower.includes('failed to read') ||
    lower.includes('could not read') ||
    lower.includes('não foi possível ler') ||
    lower.includes('arraybuffer') ||
    lower.includes('permission denied')
  ) {
    return buildMappedError('ovb-read-failed', catalog.errors.ovb.readFailed, rawDetail);
  }

  return buildMappedError('ovb-unknown', catalog.errors.ovb.unknown, rawDetail);
}

export function mapGgufError(
  error: unknown,
  catalog: MessageCatalog = PT_BR,
): MappedError<GgufErrorCategory> {
  const rawDetail = normalizeRawError(error, catalog);
  const lower = rawDetail.toLowerCase();

  // 1. Códigos estáveis emitidos pelo backend Tauri (`src-tauri/src/lib.rs`).
  if (lower.includes('[arkhe_gguf_unexpected_shape]')) {
    return buildMappedError(
      'gguf-unexpected-shape',
      catalog.errors.gguf.unexpectedShape,
      rawDetail,
    );
  }

  if (lower.includes('[arkhe_gguf_file_not_found]')) {
    return buildMappedError('gguf-file-not-found', catalog.errors.gguf.fileNotFound, rawDetail);
  }

  if (lower.includes('[arkhe_gguf_permission_denied]')) {
    return buildMappedError(
      'gguf-permission-denied',
      catalog.errors.gguf.permissionDenied,
      rawDetail,
    );
  }

  if (lower.includes('[arkhe_gguf_not_regular_file]')) {
    return buildMappedError('gguf-not-regular-file', catalog.errors.gguf.notRegularFile, rawDetail);
  }

  if (lower.includes('[arkhe_gguf_file_too_large]')) {
    return buildMappedError('gguf-file-too-large', catalog.errors.gguf.fileTooLarge, rawDetail);
  }

  if (lower.includes('[arkhe_gguf_invalid_trust_root]')) {
    return buildMappedError(
      'gguf-invalid-trust-root',
      catalog.errors.gguf.invalidTrustRoot,
      rawDetail,
    );
  }

  if (lower.includes('[arkhe_gguf_invalid_header]')) {
    return buildMappedError('gguf-invalid-header', catalog.errors.gguf.invalidHeader, rawDetail);
  }

  // 2. Classificação heurística para mensagens legadas ou de SO.
  if (
    lower.includes('forma declarada') ||
    lower.includes('forma esperada') ||
    lower.includes('unexpected shape') ||
    lower.includes('declared shape')
  ) {
    return buildMappedError(
      'gguf-unexpected-shape',
      catalog.errors.gguf.unexpectedShape,
      rawDetail,
    );
  }

  if (
    lower.includes('enoent') ||
    lower.includes('no such file') ||
    lower.includes('not found') ||
    lower.includes('não consegue encontrar') ||
    lower.includes('os error 2') ||
    lower.includes('os error 3')
  ) {
    return buildMappedError('gguf-file-not-found', catalog.errors.gguf.fileNotFound, rawDetail);
  }

  if (
    lower.includes('eacces') ||
    lower.includes('eperm') ||
    lower.includes('permission denied') ||
    lower.includes('acesso negado') ||
    lower.includes('os error 5') ||
    lower.includes('os error 13')
  ) {
    return buildMappedError(
      'gguf-permission-denied',
      catalog.errors.gguf.permissionDenied,
      rawDetail,
    );
  }

  if (
    lower.includes('não é um arquivo regular') ||
    lower.includes('não é um ficheiro regular') ||
    lower.includes('not a regular file') ||
    lower.includes('is a directory')
  ) {
    return buildMappedError('gguf-not-regular-file', catalog.errors.gguf.notRegularFile, rawDetail);
  }

  if (
    lower.includes('excede o limite') ||
    lower.includes('exceeds the') ||
    lower.includes('file too large')
  ) {
    return buildMappedError('gguf-file-too-large', catalog.errors.gguf.fileTooLarge, rawDetail);
  }

  if (
    lower.includes('raiz de confiança') ||
    lower.includes('trust_root') ||
    lower.includes('trust root')
  ) {
    return buildMappedError(
      'gguf-invalid-trust-root',
      catalog.errors.gguf.invalidTrustRoot,
      rawDetail,
    );
  }

  if (
    lower.includes('magic') ||
    lower.includes('gguf') ||
    lower.includes('header') ||
    lower.includes('cabeçalho') ||
    lower.includes('truncat') ||
    lower.includes('truncad')
  ) {
    return buildMappedError('gguf-invalid-header', catalog.errors.gguf.invalidHeader, rawDetail);
  }

  return buildMappedError('gguf-unknown', catalog.errors.gguf.unknown, rawDetail);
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
    return buildMappedError(
      'updater-unexpected-shape',
      catalog.errors.updater.unexpectedShape,
      rawDetail,
    );
  }

  if (
    lower.includes('assetnotfound') ||
    lower.includes('no update asset matched target') ||
    lower.includes('matched target') ||
    lower.includes('unsupported platform')
  ) {
    return buildMappedError(
      'updater-unsupported-platform',
      catalog.errors.updater.unsupportedPlatform,
      rawDetail,
    );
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
    return buildMappedError(
      'updater-network-timeout',
      catalog.errors.updater.networkTimeout,
      rawDetail,
    );
  }

  if (
    lower.includes('manifest') ||
    lower.includes('manifesto') ||
    lower.includes('signature') ||
    lower.includes('invalid json') ||
    lower.includes('deserialize')
  ) {
    return buildMappedError(
      'updater-invalid-manifest',
      catalog.errors.updater.invalidManifest,
      rawDetail,
    );
  }

  return buildMappedError('updater-unknown', catalog.errors.updater.unknown, rawDetail);
}
