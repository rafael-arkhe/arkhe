/**
 * Utilitários de formatação em `pt-PT` para valores técnicos apresentados na
 * consola de verificação (tamanhos de modelos GGUF, contagens do cabeçalho e
 * carimbos temporais de publicações).
 */

const BYTE_UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB'] as const;

const integerFormatter = new Intl.NumberFormat('pt-PT', {
  maximumFractionDigits: 0,
  useGrouping: 'always',
});

const decimalFormatter = new Intl.NumberFormat('pt-PT', {
  minimumFractionDigits: 2,
  maximumFractionDigits: 2,
  useGrouping: 'always',
});

const dateTimeFormatter = new Intl.DateTimeFormat('pt-PT', {
  day: 'numeric',
  month: 'short',
  year: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
});

/**
 * Formata um número inteiro de bytes em unidades binárias legíveis (`KiB`,
 * `MiB`, `GiB`, `TiB`) segundo `pt-PT`, preservando o valor exacto em bytes
 * entre parêntesis para auditabilidade.
 *
 * Exemplo: `4_638_564_680` → `"4,32 GiB (4 638 564 680 bytes)"`.
 */
export function formatByteCount(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return '0 bytes';
  }

  const wholeBytes = Math.trunc(bytes);
  const exactUnit = wholeBytes === 1 ? 'byte' : 'bytes';
  const exactFormatted = `${integerFormatter.format(wholeBytes)} ${exactUnit}`;

  if (wholeBytes < 1024) {
    return exactFormatted;
  }

  let value = wholeBytes;
  let unitIndex = 0;
  while (value >= 1024 && unitIndex < BYTE_UNITS.length - 1) {
    value /= 1024;
    unitIndex += 1;
  }

  return `${decimalFormatter.format(value)} ${BYTE_UNITS[unitIndex]} (${exactFormatted})`;
}

/**
 * Formata contagens inteiras (tensores, pares chave-valor, etc.) com separador
 * de milhares `pt-PT`, mantendo o rótulo de ausência para `null`.
 */
export function formatLocaleCount(value: number | null, absentLabel = 'ausente'): string {
  if (value === null || !Number.isFinite(value)) {
    return absentLabel;
  }
  return integerFormatter.format(value);
}

/**
 * Formata uma data ISO-8601 em formato local `pt-PT` legível.
 *
 * - `null` ou string vazia → `notDeclaredLabel` (`'não declarado'`).
 * - String inválida ou não interpretável → devolve o texto original intacto.
 */
export function formatPublishedAt(
  value: string | null,
  notDeclaredLabel = 'não declarado',
): string {
  if (value === null) {
    return notDeclaredLabel;
  }

  const trimmed = value.trim();
  if (trimmed === '') {
    return notDeclaredLabel;
  }

  // Exige estrutura minimamente reconhecível de data (evita strings puramente numéricas).
  if (!/[-/T\s]/.test(trimmed)) {
    return value;
  }

  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) {
    return value;
  }

  return dateTimeFormatter.format(parsed);
}
