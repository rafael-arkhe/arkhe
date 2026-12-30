/**
 * Parser JSON estrito em conformidade com o contrato **AACA-F0.1** (RFC 8259).
 *
 * Rejeita em modo fail-closed:
 * - surrogates UTF-16 isolados (UTF-8 inválido) em literais ou escapes `\uXXXX`;
 * - chaves duplicadas em qualquer nível de aninhamento (exatas, por escape Unicode
 *   ou por colisão após normalização Unicode NFC);
 * - literais numéricos não finitos (`NaN`, `Infinity`, `-Infinity`, overflow `1e309`);
 * - conteúdo excedente após o valor JSON raiz;
 * - caracteres de controle não escapados (`U+0000..U+001F`), vírgulas pendentes
 *   e profundidade excessiva de aninhamento.
 */

const MAX_JSON_DEPTH = 128;

function isHighSurrogate(code: number): boolean {
  return code >= 0xd800 && code <= 0xdbff;
}

function isLowSurrogate(code: number): boolean {
  return code >= 0xdc00 && code <= 0xdfff;
}

function isJsonWhitespace(code: number): boolean {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}

function isAsciiDigit(code: number): boolean {
  return code >= 0x30 && code <= 0x39;
}

function parseHexDigit(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x41 + 10;
  if (code >= 0x61 && code <= 0x66) return code - 0x61 + 10;
  return -1;
}

function assertValidUtf8ScalarSequence(raw: string): void {
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (isHighSurrogate(code)) {
      const next = i + 1 < raw.length ? raw.charCodeAt(i + 1) : -1;
      if (!isLowSurrogate(next)) {
        throw new SyntaxError(`FAIL_CLOSED (F0.1): surrogate UTF-16 alto isolado na posição ${i}.`);
      }
      i += 1;
    } else if (isLowSurrogate(code)) {
      throw new SyntaxError(`FAIL_CLOSED (F0.1): surrogate UTF-16 baixo isolado na posição ${i}.`);
    }
  }
}

class StrictJsonF01Parser {
  private readonly raw: string;
  private pos = 0;

  constructor(raw: string) {
    this.raw = raw;
  }

  parse(): unknown {
    this.skipWhitespace();
    if (this.pos >= this.raw.length) {
      throw new SyntaxError('FAIL_CLOSED (F0.1): entrada JSON vazia.');
    }
    const value = this.parseValue(0);
    this.skipWhitespace();
    if (this.pos !== this.raw.length) {
      throw new SyntaxError(
        `FAIL_CLOSED (F0.1): conteúdo excedente após o valor JSON na posição ${this.pos}.`,
      );
    }
    return value;
  }

  private skipWhitespace(): void {
    while (this.pos < this.raw.length && isJsonWhitespace(this.raw.charCodeAt(this.pos))) {
      this.pos += 1;
    }
  }

  private parseValue(depth: number): unknown {
    if (depth > MAX_JSON_DEPTH) {
      throw new SyntaxError(
        `FAIL_CLOSED (F0.1): profundidade máxima de aninhamento JSON (${MAX_JSON_DEPTH}) excedida.`,
      );
    }
    this.skipWhitespace();
    if (this.pos >= this.raw.length) {
      throw new SyntaxError('FAIL_CLOSED (F0.1): fim inesperado ao esperar valor JSON.');
    }

    const ch = this.raw.charCodeAt(this.pos);
    switch (ch) {
      case 0x7b: // '{'
        return this.parseObject(depth + 1);
      case 0x5b: // '['
        return this.parseArray(depth + 1);
      case 0x22: // '"'
        return this.parseString();
      case 0x74: // 't'
        return this.parseLiteral('true', true);
      case 0x66: // 'f'
        return this.parseLiteral('false', false);
      case 0x6e: // 'n'
        return this.parseLiteral('null', null);
      default:
        if (ch === 0x2d || isAsciiDigit(ch)) {
          return this.parseNumber();
        }
        throw new SyntaxError(`FAIL_CLOSED (F0.1): token JSON inesperado na posição ${this.pos}.`);
    }
  }

  private parseLiteral<T>(expected: string, value: T): T {
    if (!this.raw.startsWith(expected, this.pos)) {
      throw new SyntaxError(`FAIL_CLOSED (F0.1): literal JSON inválido na posição ${this.pos}.`);
    }
    this.pos += expected.length;
    return value;
  }

  private parseObject(depth: number): Record<string, unknown> {
    this.pos += 1; // consome '{'
    this.skipWhitespace();

    const obj: Record<string, unknown> = {};
    if (this.pos < this.raw.length && this.raw.charCodeAt(this.pos) === 0x7d) {
      this.pos += 1; // consome '}'
      return obj;
    }

    const seenNfcKeys = new Set<string>();

    while (true) {
      this.skipWhitespace();
      if (this.pos >= this.raw.length || this.raw.charCodeAt(this.pos) !== 0x22) {
        throw new SyntaxError(
          `FAIL_CLOSED (F0.1): chave de objeto esperada como string na posição ${this.pos}.`,
        );
      }

      const key = this.parseString();
      const normalizedKey = key.normalize('NFC');
      if (seenNfcKeys.has(normalizedKey)) {
        throw new SyntaxError(
          `FAIL_CLOSED (F0.1): chave JSON duplicada ou colisão Unicode NFC proibida ('${normalizedKey}').`,
        );
      }
      seenNfcKeys.add(normalizedKey);

      this.skipWhitespace();
      if (this.pos >= this.raw.length || this.raw.charCodeAt(this.pos) !== 0x3a) {
        throw new SyntaxError(
          `FAIL_CLOSED (F0.1): ':' esperado após chave de objeto na posição ${this.pos}.`,
        );
      }
      this.pos += 1; // consome ':'

      const value = this.parseValue(depth);
      Object.defineProperty(obj, key, {
        value,
        enumerable: true,
        writable: true,
        configurable: true,
      });

      this.skipWhitespace();
      if (this.pos >= this.raw.length) {
        throw new SyntaxError('FAIL_CLOSED (F0.1): objeto JSON não fechado.');
      }

      const sep = this.raw.charCodeAt(this.pos);
      if (sep === 0x7d) {
        this.pos += 1; // consome '}'
        return obj;
      }
      if (sep === 0x2c) {
        this.pos += 1; // consome ','
        continue;
      }
      throw new SyntaxError(
        `FAIL_CLOSED (F0.1): ',' ou '}' esperado em objeto JSON na posição ${this.pos}.`,
      );
    }
  }

  private parseArray(depth: number): unknown[] {
    this.pos += 1; // consome '['
    this.skipWhitespace();

    const arr: unknown[] = [];
    if (this.pos < this.raw.length && this.raw.charCodeAt(this.pos) === 0x5d) {
      this.pos += 1; // consome ']'
      return arr;
    }

    while (true) {
      arr.push(this.parseValue(depth));
      this.skipWhitespace();
      if (this.pos >= this.raw.length) {
        throw new SyntaxError('FAIL_CLOSED (F0.1): array JSON não fechado.');
      }
      const sep = this.raw.charCodeAt(this.pos);
      if (sep === 0x5d) {
        this.pos += 1; // consome ']'
        return arr;
      }
      if (sep === 0x2c) {
        this.pos += 1; // consome ','
        continue;
      }
      throw new SyntaxError(
        `FAIL_CLOSED (F0.1): ',' ou ']' esperado em array JSON na posição ${this.pos}.`,
      );
    }
  }

  private parseString(): string {
    this.pos += 1; // consome '"'
    let result = '';
    let chunkStart = this.pos;

    while (this.pos < this.raw.length) {
      const code = this.raw.charCodeAt(this.pos);
      if (code === 0x22) {
        result += this.raw.slice(chunkStart, this.pos);
        this.pos += 1; // consome '"'
        return result;
      }
      if (code < 0x20) {
        throw new SyntaxError(
          `FAIL_CLOSED (F0.1): caractere de controle não escapado em string na posição ${this.pos}.`,
        );
      }
      if (code === 0x5c) {
        result += this.raw.slice(chunkStart, this.pos);
        this.pos += 1; // consome '\'
        result += this.parseEscapeSequence();
        chunkStart = this.pos;
        continue;
      }
      this.pos += 1;
    }

    throw new SyntaxError('FAIL_CLOSED (F0.1): string JSON não fechada.');
  }

  private parseEscapeSequence(): string {
    if (this.pos >= this.raw.length) {
      throw new SyntaxError('FAIL_CLOSED (F0.1): sequência de escape JSON incompleta.');
    }
    const esc = this.raw.charCodeAt(this.pos);
    this.pos += 1;

    switch (esc) {
      case 0x22:
        return '"';
      case 0x5c:
        return '\\';
      case 0x2f:
        return '/';
      case 0x62:
        return '\b';
      case 0x66:
        return '\f';
      case 0x6e:
        return '\n';
      case 0x72:
        return '\r';
      case 0x74:
        return '\t';
      case 0x75: {
        const unit = this.parseHex4();
        if (isHighSurrogate(unit)) {
          if (
            this.pos + 1 >= this.raw.length ||
            this.raw.charCodeAt(this.pos) !== 0x5c ||
            this.raw.charCodeAt(this.pos + 1) !== 0x75
          ) {
            throw new SyntaxError(
              `FAIL_CLOSED (F0.1): escape de surrogate alto isolado na posição ${this.pos}.`,
            );
          }
          this.pos += 2; // consome '\u'
          const low = this.parseHex4();
          if (!isLowSurrogate(low)) {
            throw new SyntaxError(
              `FAIL_CLOSED (F0.1): par de surrogates Unicode inválido na posição ${this.pos}.`,
            );
          }
          return String.fromCharCode(unit, low);
        }
        if (isLowSurrogate(unit)) {
          throw new SyntaxError(
            `FAIL_CLOSED (F0.1): escape de surrogate baixo isolado na posição ${this.pos}.`,
          );
        }
        return String.fromCharCode(unit);
      }
      default:
        throw new SyntaxError(
          `FAIL_CLOSED (F0.1): sequência de escape JSON inválida na posição ${this.pos - 1}.`,
        );
    }
  }

  private parseHex4(): number {
    if (this.pos + 4 > this.raw.length) {
      throw new SyntaxError('FAIL_CLOSED (F0.1): escape Unicode \\uXXXX incompleto.');
    }
    let value = 0;
    for (let i = 0; i < 4; i += 1) {
      const digit = parseHexDigit(this.raw.charCodeAt(this.pos + i));
      if (digit < 0) {
        throw new SyntaxError(
          `FAIL_CLOSED (F0.1): dígito hexadecimal inválido em escape Unicode na posição ${this.pos + i}.`,
        );
      }
      value = (value << 4) | digit;
    }
    this.pos += 4;
    return value;
  }

  private parseNumber(): number {
    const start = this.pos;

    if (this.raw.charCodeAt(this.pos) === 0x2d) {
      this.pos += 1;
    }
    if (this.pos >= this.raw.length) {
      throw new SyntaxError(`FAIL_CLOSED (F0.1): número JSON incompleto na posição ${start}.`);
    }

    const firstDigit = this.raw.charCodeAt(this.pos);
    if (firstDigit === 0x30) {
      this.pos += 1;
    } else if (firstDigit >= 0x31 && firstDigit <= 0x39) {
      this.pos += 1;
      while (this.pos < this.raw.length && isAsciiDigit(this.raw.charCodeAt(this.pos))) {
        this.pos += 1;
      }
    } else {
      throw new SyntaxError(`FAIL_CLOSED (F0.1): número JSON inválido na posição ${start}.`);
    }

    if (this.pos < this.raw.length && this.raw.charCodeAt(this.pos) === 0x2e) {
      this.pos += 1;
      const fracStart = this.pos;
      while (this.pos < this.raw.length && isAsciiDigit(this.raw.charCodeAt(this.pos))) {
        this.pos += 1;
      }
      if (this.pos === fracStart) {
        throw new SyntaxError(
          `FAIL_CLOSED (F0.1): parte fracionária ausente em número JSON na posição ${start}.`,
        );
      }
    }

    if (this.pos < this.raw.length) {
      const exp = this.raw.charCodeAt(this.pos);
      if (exp === 0x65 || exp === 0x45) {
        this.pos += 1;
        if (this.pos < this.raw.length) {
          const sign = this.raw.charCodeAt(this.pos);
          if (sign === 0x2b || sign === 0x2d) {
            this.pos += 1;
          }
        }
        const expStart = this.pos;
        while (this.pos < this.raw.length && isAsciiDigit(this.raw.charCodeAt(this.pos))) {
          this.pos += 1;
        }
        if (this.pos === expStart) {
          throw new SyntaxError(
            `FAIL_CLOSED (F0.1): expoente inválido em número JSON na posição ${start}.`,
          );
        }
      }
    }

    const slice = this.raw.slice(start, this.pos);
    const num = Number(slice);
    if (!Number.isFinite(num)) {
      throw new SyntaxError(`FAIL_CLOSED (F0.1): número JSON não finito proibido ('${slice}').`);
    }
    return num;
  }
}

/**
 * Analisa texto JSON em modo estrito **AACA-F0.1** (UTF-8 NFC, sem chaves duplicadas,
 * sem números não finitos e sem conteúdo excedente).
 */
export function parseStrictJsonF01(raw: string): unknown {
  if (typeof raw !== 'string') {
    throw new TypeError('FAIL_CLOSED (F0.1): entrada JSON deve ser uma string.');
  }
  assertValidUtf8ScalarSequence(raw);
  return new StrictJsonF01Parser(raw).parse();
}
