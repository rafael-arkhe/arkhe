import { describe, expect, it } from 'vitest';

import { formatByteCount, formatLocaleCount, formatPublishedAt } from './formatters';

function normalizeSpaces(value: string): string {
  return value.replace(/\u00a0|\u202f/g, ' ');
}

describe('formatByteCount', () => {
  it('formata valores pequenos directamente em bytes sem parêntesis redundantes', () => {
    expect(formatByteCount(0)).toBe('0 bytes');
    expect(formatByteCount(1)).toBe('1 byte');
    expect(formatByteCount(128)).toBe('128 bytes');
    expect(normalizeSpaces(formatByteCount(1023))).toBe('1 023 bytes');
  });

  it('formata KiB, MiB, GiB e TiB em pt-PT preservando o total exacto em bytes', () => {
    expect(normalizeSpaces(formatByteCount(1024))).toBe('1,00 KiB (1 024 bytes)');
    expect(normalizeSpaces(formatByteCount(1536))).toBe('1,50 KiB (1 536 bytes)');
    expect(normalizeSpaces(formatByteCount(5 * 1024 * 1024))).toBe('5,00 MiB (5 242 880 bytes)');
    expect(normalizeSpaces(formatByteCount(4_638_564_680))).toBe('4,32 GiB (4 638 564 680 bytes)');
    expect(normalizeSpaces(formatByteCount(2 * 1024 ** 4))).toBe(
      '2,00 TiB (2 199 023 255 552 bytes)',
    );
  });

  it('trata valores negativos ou não finitos de forma segura', () => {
    expect(formatByteCount(-10)).toBe('0 bytes');
    expect(formatByteCount(Number.NaN)).toBe('0 bytes');
    expect(formatByteCount(Number.POSITIVE_INFINITY)).toBe('0 bytes');
  });
});

describe('formatLocaleCount', () => {
  it('mantém "ausente" para null e formata inteiros com agrupamento pt-PT', () => {
    expect(formatLocaleCount(null)).toBe('ausente');
    expect(formatLocaleCount(null, 'em falta')).toBe('em falta');
    expect(formatLocaleCount(0)).toBe('0');
    expect(formatLocaleCount(291)).toBe('291');
    expect(normalizeSpaces(formatLocaleCount(12500))).toBe('12 500');
    expect(normalizeSpaces(formatLocaleCount(1_234_567))).toBe('1 234 567');
  });
});

describe('formatPublishedAt', () => {
  it('devolve "não declarado" para null ou vazio', () => {
    expect(formatPublishedAt(null)).toBe('não declarado');
    expect(formatPublishedAt('')).toBe('não declarado');
    expect(formatPublishedAt('   ')).toBe('não declarado');
  });

  it('formata strings ISO-8601 válidas com Intl.DateTimeFormat(pt-PT)', () => {
    const formatted = formatPublishedAt('2026-12-10T14:30:00Z');
    expect(formatted).not.toBe('2026-12-10T14:30:00Z');
    expect(formatted).toContain('2026');
    expect(formatted).toMatch(/\d{2}:\d{2}/);
  });

  it('faz fallback seguro para a string original quando a data é inválida', () => {
    expect(formatPublishedAt('data-invalida')).toBe('data-invalida');
    expect(formatPublishedAt('2026-99-99T99:99:99Z')).toBe('2026-99-99T99:99:99Z');
    expect(formatPublishedAt('12345')).toBe('12345');
  });
});
