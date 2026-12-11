import { describe, expect, it } from 'vitest';

import { formatByteCount, formatLocaleCount, formatPublishedAt } from './formatters';

function normalizeSpaces(value: string): string {
  return value.replace(/\u00a0|\u202f/g, ' ');
}

describe('formatByteCount', () => {
  it('formata valores pequenos diretamente em bytes sem parênteses redundantes', () => {
    expect(formatByteCount(0)).toBe('0 bytes');
    expect(formatByteCount(1)).toBe('1 byte');
    expect(formatByteCount(128)).toBe('128 bytes');
    expect(formatByteCount(1023)).toBe('1.023 bytes');
  });

  it('formata KiB, MiB, GiB e TiB em pt-BR por padrão preservando o total exato em bytes', () => {
    expect(formatByteCount(1024)).toBe('1,00 KiB (1.024 bytes)');
    expect(formatByteCount(1536)).toBe('1,50 KiB (1.536 bytes)');
    expect(formatByteCount(5 * 1024 * 1024)).toBe('5,00 MiB (5.242.880 bytes)');
    expect(formatByteCount(4_638_564_680)).toBe('4,32 GiB (4.638.564.680 bytes)');
    expect(formatByteCount(2 * 1024 ** 4)).toBe('2,00 TiB (2.199.023.255.552 bytes)');
  });

  it('suporta formatação explícita para pt-PT e en', () => {
    expect(normalizeSpaces(formatByteCount(4_638_564_680, 'pt-PT'))).toBe(
      '4,32 GiB (4 638 564 680 bytes)',
    );
    expect(formatByteCount(4_638_564_680, 'en')).toBe('4.32 GiB (4,638,564,680 bytes)');
  });

  it('trata valores negativos ou não finitos de forma segura', () => {
    expect(formatByteCount(-10)).toBe('0 bytes');
    expect(formatByteCount(Number.NaN)).toBe('0 bytes');
    expect(formatByteCount(Number.POSITIVE_INFINITY)).toBe('0 bytes');
  });
});

describe('formatLocaleCount', () => {
  it('mantém rótulo de ausência do catálogo ativo e formata inteiros por idioma', () => {
    expect(formatLocaleCount(null)).toBe('ausente');
    expect(formatLocaleCount(null, undefined, 'en')).toBe('absent');
    expect(formatLocaleCount(null, 'em falta')).toBe('em falta');
    expect(formatLocaleCount(0)).toBe('0');
    expect(formatLocaleCount(291)).toBe('291');
    expect(formatLocaleCount(12500)).toBe('12.500');
    expect(formatLocaleCount(1_234_567)).toBe('1.234.567');
    expect(normalizeSpaces(formatLocaleCount(1_234_567, undefined, 'pt-PT'))).toBe('1 234 567');
    expect(formatLocaleCount(1_234_567, undefined, 'en')).toBe('1,234,567');
  });
});

describe('formatPublishedAt', () => {
  it('devolve rótulo de ausência do catálogo ativo para null ou vazio', () => {
    expect(formatPublishedAt(null)).toBe('não declarado');
    expect(formatPublishedAt('')).toBe('não declarado');
    expect(formatPublishedAt('   ')).toBe('não declarado');
    expect(formatPublishedAt(null, undefined, 'en')).toBe('not declared');
  });

  it('formata strings ISO-8601 válidas com Intl.DateTimeFormat por idioma', () => {
    const formatted = formatPublishedAt('2026-12-10T14:30:00Z');
    expect(formatted).not.toBe('2026-12-10T14:30:00Z');
    expect(formatted).toContain('2026');
    expect(formatted).toMatch(/\d{2}:\d{2}/);

    const formattedEn = formatPublishedAt('2026-12-10T14:30:00Z', undefined, 'en');
    expect(formattedEn).toContain('2026');
  });

  it('faz fallback seguro para a string original quando a data é inválida', () => {
    expect(formatPublishedAt('data-invalida')).toBe('data-invalida');
    expect(formatPublishedAt('2026-99-99T99:99:99Z')).toBe('2026-99-99T99:99:99Z');
    expect(formatPublishedAt('12345')).toBe('12345');
  });
});
