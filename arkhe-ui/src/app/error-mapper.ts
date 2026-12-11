/**
 * Mapeador de erros em linguagem clara (pt-BR).
 *
 * Classifica mensagens técnicas vindas dos adaptadores (`gguf-adapter`,
 * `updater-adapter` e `verify-adapter`) em um resumo acionável em português
 * do Brasil, uma sugestão de resolução e o texto técnico original preservado
 * para o painel expansível "Detalhes técnicos".
 */
import { PT_BR } from '../i18n/pt-BR';

export type WasmErrorCategory = 'wasm-fetch-failed' | 'wasm-unsupported' | 'wasm-unknown';

export type VerificationErrorCategory =
  | 'verify-malformed-json'
  | 'verify-sha256-mismatch'
  | 'verify-invalid-signature'
  | 'verify-invalid-inclusion'
  | 'verify-insufficient-quorum'
  | 'verify-unknown';

export type GgufErrorCategory =
  | 'gguf-file-not-found'
  | 'gguf-permission-denied'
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
  | GgufErrorCategory
  | UpdateErrorCategory;

export interface MappedError<C extends ErrorCategory = ErrorCategory> {
  category: C;
  summary: string;
  hint: string;
  rawDetail: string;
}

function normalizeRawError(error: unknown): string {
  const raw =
    error instanceof Error
      ? error.message
      : typeof error === 'string'
        ? error
        : error == null
          ? ''
          : String(error);
  const trimmed = raw.trim();
  return trimmed === '' ? PT_BR.errors.fallbackDetail : trimmed;
}

export function mapWasmLoadError(error: unknown): MappedError<WasmErrorCategory> {
  const rawDetail = normalizeRawError(error);
  const lower = rawDetail.toLowerCase();

  if (
    lower.includes('fetch') ||
    lower.includes('http ') ||
    lower.includes('404') ||
    lower.includes('network') ||
    lower.includes('rede') ||
    lower.includes('timeout') ||
    lower.includes('tempo limite')
  ) {
    return {
      category: 'wasm-fetch-failed',
      summary: PT_BR.errors.wasm.fetchFailed.summary,
      hint: PT_BR.errors.wasm.fetchFailed.hint,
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
      summary: PT_BR.errors.wasm.unsupported.summary,
      hint: PT_BR.errors.wasm.unsupported.hint,
      rawDetail,
    };
  }

  return {
    category: 'wasm-unknown',
    summary: PT_BR.errors.wasm.unknown.summary,
    hint: PT_BR.errors.wasm.unknown.hint,
    rawDetail,
  };
}

export function mapVerificationError(error: unknown): MappedError<VerificationErrorCategory> {
  const rawDetail = normalizeRawError(error);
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
      summary: PT_BR.errors.verification.malformedJson.summary,
      hint: PT_BR.errors.verification.malformedJson.hint,
      rawDetail,
    };
  }

  if (lower.includes('sha256') || lower.includes('sha-256') || lower.includes('digest')) {
    return {
      category: 'verify-sha256-mismatch',
      summary: PT_BR.errors.verification.sha256Mismatch.summary,
      hint: PT_BR.errors.verification.sha256Mismatch.hint,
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
      summary: PT_BR.errors.verification.invalidSignature.summary,
      hint: PT_BR.errors.verification.invalidSignature.hint,
      rawDetail,
    };
  }

  if (lower.includes('merkle') || lower.includes('inclusion') || lower.includes('inclusão')) {
    return {
      category: 'verify-invalid-inclusion',
      summary: PT_BR.errors.verification.invalidInclusion.summary,
      hint: PT_BR.errors.verification.invalidInclusion.hint,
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
      summary: PT_BR.errors.verification.insufficientQuorum.summary,
      hint: PT_BR.errors.verification.insufficientQuorum.hint,
      rawDetail,
    };
  }

  return {
    category: 'verify-unknown',
    summary: PT_BR.errors.verification.unknown.summary,
    hint: PT_BR.errors.verification.unknown.hint,
    rawDetail,
  };
}

export function mapGgufError(error: unknown): MappedError<GgufErrorCategory> {
  const rawDetail = normalizeRawError(error);
  const lower = rawDetail.toLowerCase();

  if (
    lower.includes('forma declarada') ||
    lower.includes('forma esperada') ||
    lower.includes('unexpected shape')
  ) {
    return {
      category: 'gguf-unexpected-shape',
      summary: PT_BR.errors.gguf.unexpectedShape.summary,
      hint: PT_BR.errors.gguf.unexpectedShape.hint,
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
      summary: PT_BR.errors.gguf.fileNotFound.summary,
      hint: PT_BR.errors.gguf.fileNotFound.hint,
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
      summary: PT_BR.errors.gguf.permissionDenied.summary,
      hint: PT_BR.errors.gguf.permissionDenied.hint,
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
      summary: PT_BR.errors.gguf.invalidHeader.summary,
      hint: PT_BR.errors.gguf.invalidHeader.hint,
      rawDetail,
    };
  }

  return {
    category: 'gguf-unknown',
    summary: PT_BR.errors.gguf.unknown.summary,
    hint: PT_BR.errors.gguf.unknown.hint,
    rawDetail,
  };
}

export function mapUpdateError(error: unknown): MappedError<UpdateErrorCategory> {
  const rawDetail = normalizeRawError(error);
  const lower = rawDetail.toLowerCase();

  if (
    lower.includes('forma declarada') ||
    lower.includes('forma esperada') ||
    lower.includes('unexpected shape')
  ) {
    return {
      category: 'updater-unexpected-shape',
      summary: PT_BR.errors.updater.unexpectedShape.summary,
      hint: PT_BR.errors.updater.unexpectedShape.hint,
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
      summary: PT_BR.errors.updater.unsupportedPlatform.summary,
      hint: PT_BR.errors.updater.unsupportedPlatform.hint,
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
      summary: PT_BR.errors.updater.networkTimeout.summary,
      hint: PT_BR.errors.updater.networkTimeout.hint,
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
      summary: PT_BR.errors.updater.invalidManifest.summary,
      hint: PT_BR.errors.updater.invalidManifest.hint,
      rawDetail,
    };
  }

  return {
    category: 'updater-unknown',
    summary: PT_BR.errors.updater.unknown.summary,
    hint: PT_BR.errors.updater.unknown.hint,
    rawDetail,
  };
}
