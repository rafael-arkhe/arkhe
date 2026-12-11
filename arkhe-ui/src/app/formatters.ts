/**
 * Utilitários de formatação com suporte a múltiplos idiomas (`pt-BR`, `pt-PT`, `en`)
 * para valores técnicos apresentados na console de verificação (tamanhos de
 * modelos GGUF, contagens do cabeçalho e carimbos temporais de publicações).
 */
import { DEFAULT_LOCALE, getCatalog, type SupportedLocale } from '../i18n';

const BYTE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB'] as const;

const integerFormatters = new Map<SupportedLocale, Intl.NumberFormat>();
const decimalFormatters = new Map<SupportedLocale, Intl.NumberFormat>();
const dateTimeFormatters = new Map<SupportedLocale, Intl.DateTimeFormat>();

function getIntegerFormatter(locale: SupportedLocale): Intl.NumberFormat {
  let formatter = integerFormatters.get(locale);
  if (!formatter) {
    formatter = new Intl.NumberFormat(locale, {
      maximumFractionDigits: 0,
      useGrouping: 'always',
    });
    integerFormatters.set(locale, formatter);
  }
  return formatter;
}

function getDecimalFormatter(locale: SupportedLocale): Intl.NumberFormat {
  let formatter = decimalFormatters.get(locale);
  if (!formatter) {
    formatter = new Intl.NumberFormat(locale, {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
      useGrouping: 'always',
    });
    decimalFormatters.set(locale, formatter);
  }
  return formatter;
}

function getDateTimeFormatter(locale: SupportedLocale): Intl.DateTimeFormat {
  let formatter = dateTimeFormatters.get(locale);
  if (!formatter) {
    formatter = new Intl.DateTimeFormat(locale, {
      day: 'numeric',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
    dateTimeFormatters.set(locale, formatter);
  }
  return formatter;
}

/**
 * Formata um número inteiro de bytes em unidades binárias legíveis (`KiB`,
 * `MiB`, `GiB`, `TiB`) segundo o idioma ativo (`pt-BR` por padrão), preservando
 * o valor exato em bytes entre parênteses para auditabilidade.
 */
export function formatByteCount(bytes: number, locale: SupportedLocale = DEFAULT_LOCALE): string {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return '0 bytes';
  }

  const wholeBytes = Math.trunc(bytes);
  const exactUnit = wholeBytes === 1 ? 'byte' : 'bytes';
  const exactFormatted = `${getIntegerFormatter(locale).format(wholeBytes)} ${exactUnit}`;

  if (wholeBytes < 1024) {
    return exactFormatted;
  }

  let value = wholeBytes;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < BYTE_UNITS.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }

  return `${getDecimalFormatter(locale).format(value)} ${BYTE_UNITS[unitIndex]} (${exactFormatted})`;
}

/**
 * Formata contagens inteiras (tensores, pares chave-valor, etc.) com separador
 * de milhares do idioma ativo, mantendo o rótulo de ausência para `null`.
 */
export function formatLocaleCount(
  value: number | null,
  absentLabel?: string,
  locale: SupportedLocale = DEFAULT_LOCALE,
): string {
  if (value === null || !Number.isFinite(value)) {
    return absentLabel ?? getCatalog(locale).app.inspectionCard.absentValue;
  }
  return getIntegerFormatter(locale).format(value);
}

/**
 * Formata uma data ISO-8601 em formato local legível para o idioma ativo.
 *
 * - `null` ou string vazia → `notDeclaredLabel` (padrão do catálogo do idioma).
 * - String inválida ou não interpretável → devolve o texto original intacto.
 */
export function formatPublishedAt(
  value: string | null,
  notDeclaredLabel?: string,
  locale: SupportedLocale = DEFAULT_LOCALE,
): string {
  const fallback = notDeclaredLabel ?? getCatalog(locale).app.updateResultCard.facts.notDeclared;
  if (value === null) {
    return fallback;
  }

  const trimmed = value.trim();
  if (trimmed === '') {
    return fallback;
  }

  // Exige estrutura minimamente reconhecível de data (evita strings puramente numéricas).
  if (!/[-/T\s]/.test(trimmed)) {
    return value;
  }

  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }

  return getDateTimeFormatter(locale).format(parsed);
}
