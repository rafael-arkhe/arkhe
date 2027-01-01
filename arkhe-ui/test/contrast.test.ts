/**
 * Verificação executável de contraste — cores.
 *
 * Lê `src/tokens/arkhe-tokens.css` (a fonte de verdade), resolve a cadeia
 * de `var(--…)` por tema, calcula a razão de contraste WCAG 2.x a partir da
 * luminância relativa e FALHA se algum par ficar abaixo do mínimo.
 *
 * Cobertura: critério 1.4.3 Contrast (Minimum) e 1.4.11 Non-text Contrast.
 * NÃO é conformidade WCAG completa — ver seção "não feito / não verificado"
 * no README.
 *
 * @vitest-environment node
 *   Este arquivo não toca no DOM. Em jsdom o `import.meta.url` deixa de ser
 *   um URL `file:` e `fileURLToPath` rebentaria.
 */
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

const TOKENS_PATH = fileURLToPath(new URL('../src/tokens/arkhe-tokens.css', import.meta.url));
const requireFromTest = createRequire(import.meta.url);

function readCssWithImports(filePath: string, seen = new Set<string>()): string {
  const absPath = resolve(filePath);
  if (seen.has(absPath)) return '';
  seen.add(absPath);
  const content = readFileSync(absPath, 'utf8');
  return content.replace(/@import\s+["']([^"']+)["']\s*;/g, (_match, specifier: string) => {
    const targetPath = specifier.startsWith('.')
      ? resolve(dirname(absPath), specifier)
      : requireFromTest.resolve(specifier);
    return readCssWithImports(targetPath, seen);
  });
}

// ---------------------------------------------------------------------------
// Leitura e resolução dos tokens
// ---------------------------------------------------------------------------

type TokenMap = Record<string, string>;

function parseBlocks(css: string): Array<{ selector: string; body: string }> {
  const withoutComments = css.replace(/\/\*[\s\S]*?\*\//g, '').replace(/@import\s+[^;]+;/g, '');
  const blocks: Array<{ selector: string; body: string }> = [];
  const re = /([^{}]+)\{([^{}]*)\}/g;
  let match = re.exec(withoutComments);
  while (match !== null) {
    blocks.push({ selector: match[1].trim(), body: match[2] });
    match = re.exec(withoutComments);
  }
  return blocks;
}

function parseDeclarations(body: string): TokenMap {
  const out: TokenMap = {};
  for (const chunk of body.split(';')) {
    const colon = chunk.indexOf(':');
    if (colon === -1) continue;
    const name = chunk.slice(0, colon).trim();
    const value = chunk.slice(colon + 1).trim();
    if (name.startsWith('--') && value.length > 0) out[name] = value;
  }
  return out;
}

const css = readCssWithImports(TOKENS_PATH);
const blocks = parseBlocks(css);

// Todos os blocos `:root` (primitivos + semânticos do tema escuro) fundem-se.
const rootTokens: TokenMap = {};
for (const block of blocks.filter((b) => b.selector === ':root')) {
  Object.assign(rootTokens, parseDeclarations(block.body));
}

// O tema claro reatribui apenas a camada semântica.
const lightOverrides = blocks
  .filter((b) => /\[data-theme=['"]light['"]\]/.test(b.selector))
  .reduce<TokenMap>((acc, b) => Object.assign(acc, parseDeclarations(b.body)), {});

interface Theme {
  name: string;
  tokens: TokenMap;
}

const THEMES: Theme[] = [
  { name: 'dark (default)', tokens: rootTokens },
  { name: 'light', tokens: { ...rootTokens, ...lightOverrides } },
];

function resolveValue(name: string, tokens: TokenMap, depth = 0): string {
  if (depth > 16) throw new Error(`Ciclo de var() ao resolver ${name}`);
  const raw = tokens[name];
  if (raw === undefined) throw new Error(`Token inexistente: ${name}`);

  const varMatch = /^var\(\s*(--[\w-]+)\s*(?:,([\s\S]+))?\)$/.exec(raw);
  if (!varMatch) return raw;

  const referenced = varMatch[1];
  if (tokens[referenced] !== undefined) return resolveValue(referenced, tokens, depth + 1);
  if (varMatch[2]) return varMatch[2].trim();
  throw new Error(`var(${referenced}) sem fallback e sem definição`);
}

// ---------------------------------------------------------------------------
// Matemática WCAG
// ---------------------------------------------------------------------------

interface Rgb {
  r: number;
  g: number;
  b: number;
}

interface Rgba extends Rgb {
  a: number;
}

function parseColorWithAlpha(value: string): Rgba | null {
  const hex = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(value);
  if (hex) {
    const h = hex[1];
    const full =
      h.length === 3
        ? h
            .split('')
            .map((c) => c + c)
            .join('')
        : h;
    return {
      r: parseInt(full.slice(0, 2), 16),
      g: parseInt(full.slice(2, 4), 16),
      b: parseInt(full.slice(4, 6), 16),
      a: 1,
    };
  }

  const fn = /^rgba?\(\s*([\d.]+)[\s,]+([\d.]+)[\s,]+([\d.]+)(?:[\s,/]+([\d.]+))?\s*\)$/i.exec(
    value,
  );
  if (fn) {
    const alpha = fn[4] === undefined ? 1 : Number(fn[4]);
    return { r: Number(fn[1]), g: Number(fn[2]), b: Number(fn[3]), a: alpha };
  }

  return null;
}

/** Composição Porter-Duff source-over de uma cor com alfa sobre um fundo opaco. */
function compositeOver(fg: Rgba, bg: Rgb): Rgb {
  const a = fg.a;
  return {
    r: fg.r * a + bg.r * (1 - a),
    g: fg.g * a + bg.g * (1 - a),
    b: fg.b * a + bg.b * (1 - a),
  };
}

function parseColor(value: string): Rgb | null {
  const rgba = parseColorWithAlpha(value);
  if (!rgba || rgba.a < 1) return null;
  return { r: rgba.r, g: rgba.g, b: rgba.b };
}

function channelToLinear(channel8bit: number): number {
  const c = channel8bit / 255;
  return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
}

/** Luminância relativa — WCAG 2.x, definição de `relative luminance`. */
function relativeLuminance({ r, g, b }: Rgb): number {
  return 0.2126 * channelToLinear(r) + 0.7152 * channelToLinear(g) + 0.0722 * channelToLinear(b);
}

/** Razão de contraste — (L_claro + 0.05) / (L_escuro + 0.05), de 1:1 a 21:1. */
function contrastRatio(a: Rgb, b: Rgb): number {
  const la = relativeLuminance(a);
  const lb = relativeLuminance(b);
  const lighter = Math.max(la, lb);
  const darker = Math.min(la, lb);
  return (lighter + 0.05) / (darker + 0.05);
}

function rgbFor(theme: Theme, token: string): Rgb {
  const resolved = resolveValue(token, theme.tokens);
  const rgb = parseColor(resolved);
  if (!rgb) throw new Error(`Token ${token} não resolveu para cor opaca (obtido: ${resolved})`);
  return rgb;
}

function rgbaFor(theme: Theme, token: string): Rgba {
  const resolved = resolveValue(token, theme.tokens);
  const rgba = parseColorWithAlpha(resolved);
  if (!rgba) throw new Error(`Token ${token} não resolveu para cor válida (obtido: ${resolved})`);
  return rgba;
}

function contrastOverSurface(theme: Theme, fgToken: string, bgToken: string): number {
  const bg = rgbFor(theme, bgToken);
  const fg = compositeOver(rgbaFor(theme, fgToken), bg);
  return contrastRatio(fg, bg);
}

// ---------------------------------------------------------------------------
// Pares exigidos
// ---------------------------------------------------------------------------

const TEXT_MIN = 4.5; // 1.4.3 — texto normal
const UI_MIN = 3.0; // 1.4.11 / texto grande

interface Pair {
  label: string;
  fg: string;
  bg: string;
  min: number;
}

const TEXT_PAIRS: Pair[] = [
  { label: 'texto primário / canvas', fg: '--text-primary', bg: '--surface', min: TEXT_MIN },
  { label: 'texto primário / painel', fg: '--text-primary', bg: '--panel', min: TEXT_MIN },
  { label: 'texto primário / controle', fg: '--text-primary', bg: '--control', min: TEXT_MIN },
  { label: 'texto secundário / painel', fg: '--text-secondary', bg: '--panel', min: TEXT_MIN },
  { label: 'texto secundário / canvas', fg: '--text-secondary', bg: '--surface', min: TEXT_MIN },
  { label: 'texto discreto / painel', fg: '--text-muted', bg: '--panel', min: TEXT_MIN },
  { label: 'texto discreto / controle', fg: '--text-muted', bg: '--control', min: TEXT_MIN },
  // rótulo sobre o fundo do botão
  { label: 'rótulo primário / fundo da marca', fg: '--on-brand', bg: '--brand', min: TEXT_MIN },
  {
    label: 'rótulo primário / marca (hover)',
    fg: '--on-brand',
    bg: '--brand-strong',
    min: TEXT_MIN,
  },
  { label: 'rótulo destrutivo / fundo', fg: '--on-danger', bg: '--danger', min: TEXT_MIN },
  {
    label: 'rótulo destrutivo / fundo (hover)',
    fg: '--on-danger',
    bg: '--danger-strong',
    min: TEXT_MIN,
  },
  {
    label: 'texto primário / banner de aviso',
    fg: '--text-primary',
    bg: '--status-partial-bg',
    min: TEXT_MIN,
  },
];

// Acentos semânticos usados como TEXTO (navegação, skills, sub-agentes, aviso, erro)
const ACCENT_TEXT_PAIRS: Pair[] = [
  { label: 'marca (cyan) / canvas', fg: '--brand', bg: '--surface', min: TEXT_MIN },
  { label: 'marca (cyan) / painel', fg: '--brand', bg: '--panel', min: TEXT_MIN },
  { label: 'skills (teal) / painel', fg: '--skill', bg: '--panel', min: TEXT_MIN },
  { label: 'sub-agentes (violet) / painel', fg: '--subagent', bg: '--panel', min: TEXT_MIN },
  { label: 'aviso (amber) / painel', fg: '--warning', bg: '--panel', min: TEXT_MIN },
  { label: 'erro (rose) / painel', fg: '--danger', bg: '--panel', min: TEXT_MIN },
];

// Badges de estado: fundo tinta sólida + texto do estado
const STATUS_PAIRS: Pair[] = [
  {
    label: 'badge verified',
    fg: '--status-verified-fg',
    bg: '--status-verified-bg',
    min: TEXT_MIN,
  },
  { label: 'badge partial', fg: '--status-partial-fg', bg: '--status-partial-bg', min: TEXT_MIN },
  { label: 'badge pending', fg: '--status-pending-fg', bg: '--status-pending-bg', min: TEXT_MIN },
  { label: 'badge error', fg: '--status-error-fg', bg: '--status-error-bg', min: TEXT_MIN },
];

// Ícones/indicadores de estado (elementos não textuais)
const UI_PAIRS: Pair[] = [
  { label: 'indicador de marca / canvas', fg: '--brand', bg: '--surface', min: UI_MIN },
  { label: 'indicador de skills / painel', fg: '--skill', bg: '--panel', min: UI_MIN },
  { label: 'indicador de sub-agentes / painel', fg: '--subagent', bg: '--panel', min: UI_MIN },
  { label: 'indicador de aviso / painel', fg: '--warning', bg: '--panel', min: UI_MIN },
  { label: 'indicador de erro / painel', fg: '--danger', bg: '--panel', min: UI_MIN },
  { label: 'anel de foco / canvas', fg: '--focus-ring', bg: '--surface', min: UI_MIN },
  { label: 'anel de foco / painel', fg: '--focus-ring', bg: '--panel', min: UI_MIN },
  // Contornos opacos de controles interativos em repouso (SC 1.4.11)
  { label: 'contorno de controle / canvas', fg: '--border-control', bg: '--surface', min: UI_MIN },
  { label: 'contorno de controle / painel', fg: '--border-control', bg: '--panel', min: UI_MIN },
  {
    label: 'contorno de controle / controle',
    fg: '--border-control',
    bg: '--control',
    min: UI_MIN,
  },
  {
    label: 'contorno de controle forte / canvas',
    fg: '--border-control-strong',
    bg: '--surface',
    min: UI_MIN,
  },
  {
    label: 'contorno de controle forte / painel',
    fg: '--border-control-strong',
    bg: '--panel',
    min: UI_MIN,
  },
  {
    label: 'contorno de controle forte / controle',
    fg: '--border-control-strong',
    bg: '--control',
    min: UI_MIN,
  },
];

const ALL_PAIRS = [...TEXT_PAIRS, ...ACCENT_TEXT_PAIRS, ...STATUS_PAIRS, ...UI_PAIRS];

function formatReport(failures: string[]): string {
  const lines: string[] = ['', 'Falhas de contraste:', ''];
  for (const f of failures) lines.push(`  - ${f}`);
  lines.push('');
  return lines.join('\n');
}

// ---------------------------------------------------------------------------
// Testes
// ---------------------------------------------------------------------------

describe('tokens: arquitectura em duas camadas', () => {
  it('a cor/texto resolve para hex opaco em ambos os temas (sem depender do Tailwind)', () => {
    for (const theme of THEMES) {
      expect(() => rgbFor(theme, '--surface')).not.toThrow();
      expect(() => rgbFor(theme, '--panel')).not.toThrow();
      expect(() => rgbFor(theme, '--text-primary')).not.toThrow();
    }
  });

  it('a paleta Arkhe é própria: não referencia escalas do Tailwind', () => {
    const paletteValues = Object.entries(rootTokens)
      .filter(([name]) => name.startsWith('--palette-'))
      .map(([, value]) => value);
    expect(paletteValues.length).toBeGreaterThan(0);
    for (const value of paletteValues) {
      expect(value).not.toMatch(/\bzinc\b|\bvar\(--color-/);
    }
  });

  it('os primitivos são partilhados: o tema claro só reatribui a camada semântica', () => {
    // Nenhum override do tema claro pode tocar em `--palette-*`.
    for (const name of Object.keys(lightOverrides)) {
      expect(name.startsWith('--palette-')).toBe(false);
    }
    // E os primitivos presentes nos dois temas têm de ser idênticos.
    const darkPrimitives = Object.entries(rootTokens).filter(([n]) => n.startsWith('--palette-'));
    expect(darkPrimitives.length).toBeGreaterThan(0);
    for (const [name, value] of darkPrimitives) {
      expect(THEMES[1].tokens[name]).toBe(value);
    }
  });

  it('dark-first: o tema escuro é o default em :root', () => {
    // A declaração em :root aponta para o primitivo…
    expect(rootTokens['--surface']).toBe('var(--palette-arkhe-canvas)');
    // …e resolve para o valor Arkhe escuro, não para um valor claro.
    expect(resolveValue('--surface', rootTokens)).toBe('#09090b');
  });

  it('o tema claro produz valores semânticos diferentes do escuro', () => {
    for (const token of ['--surface', '--panel', '--text-primary', '--brand']) {
      expect(resolveValue(token, THEMES[1].tokens)).not.toBe(resolveValue(token, THEMES[0].tokens));
    }
  });

  it('a camada 2 não contém hex nem rgba literais e distingue --danger de --danger-strong no tema escuro', () => {
    const literalColor = /#[0-9a-f]{3,8}\b|\brgba?\(/i;
    // Isolamento temporário restrito aos 12 tokens emitidos por `buildCraftThemeLines` em
    // `arkhe-chain/packages/tokens/scripts/build.mjs` até migração para referências `--palette-*`.
    // Todos esses pares continuam validados explicitamente por razão de contraste WCAG abaixo.
    const isTemporaryCraftLiteral = (name: string): boolean =>
      name.startsWith('--craft-chart-') || name.startsWith('--craft-skeleton-');

    for (const [name, value] of Object.entries(rootTokens)) {
      if (name.startsWith('--palette-') || isTemporaryCraftLiteral(name)) continue;
      expect(value, `token escuro ${name} tem cor literal`).not.toMatch(literalColor);
    }

    for (const [name, value] of Object.entries(lightOverrides)) {
      if (isTemporaryCraftLiteral(name)) continue;
      expect(value, `token claro ${name} tem cor literal`).not.toMatch(literalColor);
    }

    const mediaLightBlocks = blocks.filter((b) => b.selector === ':root:not([data-theme])');
    expect(mediaLightBlocks.length).toBeGreaterThan(0);
    for (const block of mediaLightBlocks) {
      for (const [name, value] of Object.entries(parseDeclarations(block.body))) {
        if (isTemporaryCraftLiteral(name)) continue;
        expect(value, `token prefers-color-scheme ${name} tem cor literal`).not.toMatch(
          literalColor,
        );
      }
    }

    expect(rootTokens['--danger']).toBe('var(--palette-rose-400)');
    expect(rootTokens['--danger-strong']).toBe('var(--palette-rose-300)');
    expect(resolveValue('--danger', rootTokens)).not.toBe(
      resolveValue('--danger-strong', rootTokens),
    );
  });

  it('valida contraste WCAG e paridade de tema para --craft-chart-* e --craft-skeleton-*', () => {
    const craftPairs: Pair[] = [
      {
        label: 'craft chart axis / surface',
        fg: '--craft-chart-axis',
        bg: '--craft-chart-surface',
        min: TEXT_MIN,
      },
      {
        label: 'craft chart primary / surface',
        fg: '--craft-chart-primary',
        bg: '--craft-chart-surface',
        min: TEXT_MIN,
      },
      {
        label: 'craft chart secondary / surface',
        fg: '--craft-chart-secondary',
        bg: '--craft-chart-surface',
        min: TEXT_MIN,
      },
      {
        label: 'craft chart success / surface',
        fg: '--craft-chart-success',
        bg: '--craft-chart-surface',
        min: TEXT_MIN,
      },
      {
        label: 'craft chart warning / surface',
        fg: '--craft-chart-warning',
        bg: '--craft-chart-surface',
        min: TEXT_MIN,
      },
      {
        label: 'craft chart danger / surface',
        fg: '--craft-chart-danger',
        bg: '--craft-chart-surface',
        min: TEXT_MIN,
      },
      {
        label: 'craft chart border / surface',
        fg: '--craft-chart-border',
        bg: '--craft-chart-surface',
        min: UI_MIN,
      },
      {
        label: 'craft chart gridline / surface',
        fg: '--craft-chart-gridline',
        bg: '--craft-chart-surface',
        min: UI_MIN,
      },
      {
        label: 'craft skeleton border / base',
        fg: '--craft-skeleton-border',
        bg: '--craft-skeleton-base',
        min: UI_MIN,
      },
      {
        label: 'craft skeleton border / surface',
        fg: '--craft-skeleton-border',
        bg: '--surface',
        min: UI_MIN,
      },
      {
        label: 'craft skeleton border / panel',
        fg: '--craft-skeleton-border',
        bg: '--panel',
        min: UI_MIN,
      },
    ];

    for (const theme of THEMES) {
      const failures: string[] = [];
      for (const pair of craftPairs) {
        const ratio = contrastRatio(rgbFor(theme, pair.fg), rgbFor(theme, pair.bg));
        if (ratio < pair.min) {
          failures.push(
            `[${theme.name}] ${pair.label}: ${ratio.toFixed(2)}:1 < ${pair.min}:1 ` +
              `(${pair.fg} sobre ${pair.bg})`,
          );
        }
      }
      expect(failures, formatReport(failures)).toEqual([]);

      // Shimmer do skeleton deve ser opaco e visualmente distinto da base em ambos os temas.
      expect(() => rgbFor(theme, '--craft-skeleton-highlight')).not.toThrow();
      expect(resolveValue('--craft-skeleton-highlight', theme.tokens)).not.toBe(
        resolveValue('--craft-skeleton-base', theme.tokens),
      );
    }

    // Paridade entre `[data-theme="light"]` e `@media (prefers-color-scheme: light)` para `--craft-*`.
    const mediaLightDecls = blocks
      .filter((b) => b.selector === ':root:not([data-theme])')
      .reduce<TokenMap>((acc, b) => Object.assign(acc, parseDeclarations(b.body)), {});
    for (const [name, value] of Object.entries(lightOverrides)) {
      if (!name.startsWith('--craft-chart-') && !name.startsWith('--craft-skeleton-')) continue;
      expect(mediaLightDecls[name], `paridade prefers-color-scheme para ${name}`).toBe(value);
    }
  });
});

describe('contraste WCAG', () => {
  for (const theme of THEMES) {
    it(`todos os pares passam os mínimos no tema ${theme.name}`, () => {
      const failures: string[] = [];
      const measured: string[] = [];

      for (const pair of ALL_PAIRS) {
        const ratio = contrastRatio(rgbFor(theme, pair.fg), rgbFor(theme, pair.bg));
        const ok = ratio >= pair.min;
        measured.push(
          `    ${ok ? 'PASS' : 'FAIL'}  ${ratio.toFixed(2).padStart(6)}:1 ` +
            `(min ${pair.min.toFixed(1)})  ${pair.label}`,
        );
        if (!ok) {
          failures.push(
            `${pair.label}: ${ratio.toFixed(2)}:1 < ${pair.min}:1 ` +
              `(${pair.fg} sobre ${pair.bg})`,
          );
        }
      }

      // Diagnóstico completo quando falha.
      if (failures.length > 0) {
        console.log(`\n[${theme.name}]\n${measured.join('\n')}`);
        throw new Error(formatReport(failures));
      }

      // Auditoria sob pedido: ARKHE_CONTRAST_REPORT=1 npx vitest run test/contrast.test.ts
      if (process.env.ARKHE_CONTRAST_REPORT) {
        console.log(`\n[${theme.name}] ${ALL_PAIRS.length} pares medidos\n${measured.join('\n')}`);
      }

      expect(failures, formatReport(failures)).toHaveLength(0);
    });
  }

  it('calcula a razão de contraste segundo a definição WCAG', () => {
    // Âncoras conhecidas: preto/branco = 21:1, e uma igualdade = 1:1.
    expect(contrastRatio({ r: 0, g: 0, b: 0 }, { r: 255, g: 255, b: 255 })).toBeCloseTo(21, 1);
    expect(contrastRatio({ r: 9, g: 9, b: 11 }, { r: 9, g: 9, b: 11 })).toBeCloseTo(1, 5);
  });
});

describe('contornos de controle em repouso (SC 1.4.11)', () => {
  const surfaces = ['--surface', '--panel', '--control'] as const;
  const controlBorders = ['--border-control', '--border-control-strong'] as const;

  for (const theme of THEMES) {
    it(`contornos de controle são opacos e cumprem ≥ 3:1 no tema ${theme.name}`, () => {
      for (const border of controlBorders) {
        const borderRgb = rgbFor(theme, border);
        for (const surface of surfaces) {
          const ratio = contrastRatio(borderRgb, rgbFor(theme, surface));
          expect(ratio).toBeGreaterThanOrEqual(UI_MIN);
        }
      }
    });
  }

  it('compõe cores rgba() sobre superfícies opacas para auditar contornos translúcidos', () => {
    // Âncoras de composição alpha-over-opaque
    expect(compositeOver({ r: 255, g: 255, b: 255, a: 0.5 }, { r: 0, g: 0, b: 0 })).toEqual({
      r: 127.5,
      g: 127.5,
      b: 127.5,
    });
    expect(compositeOver({ r: 100, g: 150, b: 200, a: 1 }, { r: 10, g: 20, b: 30 })).toEqual({
      r: 100,
      g: 150,
      b: 200,
    });
    expect(compositeOver({ r: 100, g: 150, b: 200, a: 0 }, { r: 10, g: 20, b: 30 })).toEqual({
      r: 10,
      g: 20,
      b: 30,
    });

    // Contornos decorativos translúcidos ficam abaixo de 3:1 (por isso não servem em controles interativos)
    const decorativeBorders = ['--border-default', '--border-strong'] as const;
    for (const theme of THEMES) {
      for (const border of decorativeBorders) {
        const parsed = rgbaFor(theme, border);
        expect(parsed.a).toBeLessThan(1);
        for (const surface of surfaces) {
          const ratio = contrastOverSurface(theme, border, surface);
          expect(ratio).toBeGreaterThan(1);
          expect(ratio).toBeLessThan(UI_MIN);
        }
      }
    }
  });

  it('o estado de foco cumpre ≥ 3:1 (o estado é distinguível)', () => {
    for (const theme of THEMES) {
      expect(
        contrastRatio(rgbFor(theme, '--focus-ring'), rgbFor(theme, '--surface')),
      ).toBeGreaterThanOrEqual(UI_MIN);
    }
  });

  it('impede que componentes interativos referenciem tokens decorativos --border-default ou --border-strong', () => {
    const readRel = (relPath: string) =>
      readFileSync(fileURLToPath(new URL(relPath, import.meta.url)), 'utf8');

    const decorativeTokenRe =
      /\b(?:hover:)?border-border-(?:default|strong)\b|var\(--border-(?:default|strong)\)/;

    // Primitivos e controles de shell cuja borda inteira é de controle interativo
    const interactiveComponentFiles = [
      '../src/components/primitives/Button.tsx',
      '../src/components/primitives/IconButton.tsx',
      '../src/components/primitives/Input.tsx',
      '../src/components/primitives/SegmentedControl.tsx',
      '../src/components/primitives/Select.tsx',
      '../src/components/primitives/Tabs.tsx',
      '../src/components/primitives/TechnicalDetails.tsx',
      '../src/components/primitives/Textarea.tsx',
      '../src/components/shell/ThemeToggle.tsx',
      '../src/components/shell/LocaleSelector.tsx',
    ];

    for (const relPath of interactiveComponentFiles) {
      const source = readRel(relPath);
      expect(source, `${relPath} deve usar border-border-control`).toContain(
        'border-border-control',
      );
      expect(
        source,
        `${relPath} não deve usar tokens decorativos --border-default/--border-strong`,
      ).not.toMatch(decorativeTokenRe);
    }

    // Card variant="interactive"
    const cardSource = readRel('../src/components/primitives/Card.tsx');
    const cardInteractiveMatch = cardSource.match(/interactive:\s*\[([\s\S]*?)\]/);
    expect(cardInteractiveMatch, 'Card.tsx deve definir a variante interactive').not.toBeNull();
    const cardInteractiveBlock = cardInteractiveMatch?.[1] ?? '';
    expect(cardInteractiveBlock).toContain('border-border-control');
    expect(cardInteractiveBlock).toContain('hover:border-border-control-strong');
    expect(cardInteractiveBlock).not.toMatch(decorativeTokenRe);

    // FileDropzone state="idle"
    const dropzoneSource = readRel('../src/components/primitives/FileDropzone.tsx');
    const dropzoneIdleMatch = dropzoneSource.match(/idle:\s*([^\n,]+)/);
    expect(dropzoneIdleMatch, 'FileDropzone.tsx deve definir o estado idle').not.toBeNull();
    const dropzoneIdleLine = dropzoneIdleMatch?.[1] ?? '';
    expect(dropzoneIdleLine).toContain('border-border-control');
    expect(dropzoneIdleLine).not.toMatch(decorativeTokenRe);

    // TopNav ModeToggle wrapper mobile
    const topNavSource = readRel('../src/components/shell/TopNav.tsx');
    const modeToggleMatch = topNavSource.match(/<ModeToggle[\s\S]*?\/>/);
    expect(modeToggleMatch, 'TopNav.tsx deve renderizar <ModeToggle />').not.toBeNull();
    const modeToggleBlock = modeToggleMatch?.[0] ?? '';
    expect(modeToggleBlock).toContain('border-border-control');
    expect(modeToggleBlock).not.toMatch(decorativeTokenRe);

    // Regras CSS de controles interativos em verifier.css e desktop.css
    const verifierCss = readRel('../src/app/verifier.css');
    const desktopCss = readRel('../src/app/desktop.css');
    const extractRule = (cssSource: string, selector: string) => {
      const ruleBlock = parseBlocks(cssSource).find((block) =>
        block.selector
          .split(',')
          .map((part) => part.trim())
          .includes(selector),
      );
      return ruleBlock?.body ?? '';
    };

    const verifierRestSelectors = ['.ovb-btn--secondary', '.gguf-model-item'];
    for (const selector of verifierRestSelectors) {
      const ruleBody = extractRule(verifierCss, selector);
      expect(ruleBody, `verifier.css ${selector} deve usar var(--border-control)`).toContain(
        'var(--border-control)',
      );
      expect(ruleBody, `verifier.css ${selector} não deve usar tokens decorativos`).not.toMatch(
        decorativeTokenRe,
      );
    }

    const verifierHoverSelectors = [
      '.ovb-btn--secondary:hover:not(:disabled)',
      '.gguf-model-item:hover',
    ];
    for (const selector of verifierHoverSelectors) {
      const ruleBody = extractRule(verifierCss, selector);
      expect(ruleBody, `verifier.css ${selector} deve usar var(--border-control-strong)`).toContain(
        'var(--border-control-strong)',
      );
      expect(ruleBody, `verifier.css ${selector} não deve usar tokens decorativos`).not.toMatch(
        decorativeTokenRe,
      );
    }

    expect(
      verifierCss,
      'verifier.css não deve mais declarar .ovb-trust-signer-modal__input (adotar @arkhe/ui Input)',
    ).not.toMatch(/\.ovb-trust-signer-modal__input\b/);
    expect(
      verifierCss,
      'verifier.css não deve mais declarar .gguf-tabs__btn--active (adotar @arkhe/ui Tabs)',
    ).not.toMatch(/\.gguf-tabs__btn--active\b/);

    // Regras migradas para CSS Modules (TrustRootSelector)
    const trustRootCss = readRel('../src/app/TrustRootSelector.module.css');
    const trustRootSelect = extractRule(trustRootCss, '.select');
    expect(
      trustRootSelect,
      'TrustRootSelector.module.css .select deve usar var(--border-control)',
    ).toContain('var(--border-control)');
    expect(
      trustRootSelect,
      'TrustRootSelector.module.css .select não deve usar tokens decorativos',
    ).not.toMatch(decorativeTokenRe);

    const trustRootSelectHover = extractRule(trustRootCss, '.select:hover');
    expect(
      trustRootSelectHover,
      'TrustRootSelector.module.css .select:hover deve usar var(--border-control-strong)',
    ).toContain('var(--border-control-strong)');
    expect(
      trustRootSelectHover,
      'TrustRootSelector.module.css .select:hover não deve usar tokens decorativos',
    ).not.toMatch(decorativeTokenRe);

    const ggufDropzone = extractRule(desktopCss, '.app-gguf-dropzone');
    expect(ggufDropzone).toContain('var(--border-control)');
    expect(ggufDropzone).not.toMatch(decorativeTokenRe);

    const ovbDropzone = extractRule(verifierCss, '.ovb-dropzone');
    expect(ovbDropzone).toContain('var(--border-control)');
    expect(ovbDropzone).not.toMatch(decorativeTokenRe);
    expect(ovbDropzone).not.toMatch(/\bborder:\s*0\b/);

    const trustRootPresets = extractRule(desktopCss, '.app-trust-root__presets');
    expect(trustRootPresets).toContain('var(--border-control)');
    expect(trustRootPresets).not.toMatch(decorativeTokenRe);
    expect(trustRootPresets).not.toMatch(/\bborder:\s*0\b/);

    const updateProgress = extractRule(desktopCss, '.app-update__progress');
    expect(updateProgress).toContain('var(--border-control)');
    expect(updateProgress).not.toMatch(decorativeTokenRe);
    expect(updateProgress).not.toMatch(/\bborder:\s*0\b/);
  });

  it('impede referências a tokens CSS indefinidos em verifier.css e desktop.css (Falha F24)', () => {
    const definedTokens = new Set<string>();
    for (const block of blocks) {
      for (const name of Object.keys(parseDeclarations(block.body))) {
        definedTokens.add(name);
      }
    }

    const stylesheets = ['../src/app/verifier.css', '../src/app/desktop.css'];
    for (const relPath of stylesheets) {
      const source = readFileSync(fileURLToPath(new URL(relPath, import.meta.url)), 'utf8');
      const withoutComments = source.replace(/\/\*[\s\S]*?\*\//g, '');
      const referenced = new Set<string>();
      for (const match of withoutComments.matchAll(/var\(\s*(--[\w-]+)/g)) {
        referenced.add(match[1]);
      }

      expect(referenced.size, `${relPath} deve referenciar tokens CSS`).toBeGreaterThan(0);

      const undefinedTokens = [...referenced].filter((token) => !definedTokens.has(token));
      expect(
        undefinedTokens,
        `${relPath} referencia tokens CSS indefinidos: ${undefinedTokens.join(', ')}`,
      ).toEqual([]);
    }
  });
});

describe('superfície Enterprise (WCAG 1.4.3 e 1.4.11)', () => {
  const enterpriseCss = readFileSync(
    fileURLToPath(new URL('../src/styles/surfaces/enterprise.css', import.meta.url)),
    'utf8',
  );
  const enterpriseBlocks = parseBlocks(enterpriseCss);
  const extractEnterpriseRule = (selector: string) => {
    const ruleBlock = enterpriseBlocks.find((block) =>
      block.selector
        .split(',')
        .map((part) => part.trim())
        .includes(selector),
    );
    return ruleBlock?.body ?? '';
  };

  it('vincula .ent-choice small, .ent-choice e .ent-focus-row a tokens com contraste compatível e define .ent-fieldset', () => {
    const choiceSmall = extractEnterpriseRule('.ent-choice small');
    expect(choiceSmall).toContain('color: var(--arkhe-on-surface-variant)');
    expect(choiceSmall).not.toContain('var(--arkhe-outline)');

    const choiceCard = extractEnterpriseRule('.ent-choice');
    expect(choiceCard).toContain('border: 1px solid var(--arkhe-input-border)');
    expect(choiceCard).not.toContain('var(--arkhe-outline-variant)');

    const focusRow = extractEnterpriseRule('.ent-focus-row');
    expect(focusRow).toContain('border: 1px solid var(--arkhe-input-border)');
    expect(focusRow).not.toContain('var(--arkhe-border)');

    const fieldset = extractEnterpriseRule('.ent-fieldset');
    expect(fieldset).toContain('border: 0');
    expect(fieldset).toContain('padding: 0');
    expect(fieldset).toContain('margin: 0');

    const legend = extractEnterpriseRule('.ent-fieldset > legend');
    expect(legend).toContain('padding: 0');
  });

  it('atinge >= 4.5:1 em .ent-choice.selected small e >= 3:1 nas bordas de .ent-choice e .ent-focus-row no tema claro', () => {
    const lightTheme = THEMES[1];
    const textRgb = rgbFor(lightTheme, '--arkhe-on-surface-variant');
    const selectedBgVendored = parseColor('#eff4ff');
    const selectedBgUpstream = parseColor('#f0f5ff');
    expect(selectedBgVendored).not.toBeNull();
    expect(selectedBgUpstream).not.toBeNull();
    if (selectedBgVendored && selectedBgUpstream) {
      expect(contrastRatio(textRgb, selectedBgVendored)).toBeGreaterThanOrEqual(TEXT_MIN);
      expect(contrastRatio(textRgb, selectedBgUpstream)).toBeGreaterThanOrEqual(TEXT_MIN);
    }

    const borderRgb = rgbFor(lightTheme, '--arkhe-input-border');
    const whiteSurface = rgbFor(lightTheme, '--arkhe-surface-lowest');
    const lowSurface = rgbFor(lightTheme, '--arkhe-surface-low');
    expect(contrastRatio(borderRgb, whiteSurface)).toBeGreaterThanOrEqual(UI_MIN);
    expect(contrastRatio(borderRgb, lowSurface)).toBeGreaterThanOrEqual(UI_MIN);
  });
});

describe('AppLauncher (WCAG 1.4.3 e 1.4.11)', () => {
  const baseCss = readFileSync(
    fileURLToPath(new URL('../src/styles/surfaces/base.css', import.meta.url)),
    'utf8',
  );
  const baseBlocks = parseBlocks(baseCss);
  const extractBaseRule = (selector: string) => {
    const ruleBlock = baseBlocks.find((block) =>
      block.selector
        .split(',')
        .map((part) => part.trim())
        .includes(selector),
    );
    return ruleBlock?.body ?? '';
  };

  it('vincula .arkhe-launcher-item.active a tokens semânticos sem hex literais', () => {
    const itemRule = extractBaseRule('.arkhe-launcher-item');
    expect(itemRule).toContain('border: 1px solid transparent');

    const activeRule = extractBaseRule('.arkhe-launcher-item.active');
    expect(activeRule).toContain('background: var(--arkhe-secondary-container)');
    expect(activeRule).toContain('border: 1px solid var(--arkhe-primary)');
    expect(activeRule).not.toMatch(/#/);

    const strongRule = extractBaseRule('.arkhe-launcher-copy strong');
    expect(strongRule).toContain('color: var(--arkhe-on-surface)');

    const smallRule = extractBaseRule('.arkhe-launcher-copy small');
    expect(smallRule).toContain('color: var(--arkhe-on-surface-variant)');
  });

  it('atinge >= 4.5:1 para título e descrição e >= 3:1 para borda ativa nos temas escuro e claro', () => {
    for (const theme of THEMES) {
      const activeBg = rgbFor(theme, '--arkhe-secondary-container');
      const titleFg = rgbFor(theme, '--arkhe-on-surface');
      const descriptionFg = rgbFor(theme, '--arkhe-on-surface-variant');
      const borderFg = rgbFor(theme, '--arkhe-primary');

      expect(
        contrastRatio(titleFg, activeBg),
        `[${theme.name}] .arkhe-launcher-copy strong sobre --arkhe-secondary-container`,
      ).toBeGreaterThanOrEqual(TEXT_MIN);
      expect(
        contrastRatio(descriptionFg, activeBg),
        `[${theme.name}] .arkhe-launcher-copy small sobre --arkhe-secondary-container`,
      ).toBeGreaterThanOrEqual(TEXT_MIN);
      expect(
        contrastRatio(borderFg, activeBg),
        `[${theme.name}] borda --arkhe-primary sobre --arkhe-secondary-container`,
      ).toBeGreaterThanOrEqual(UI_MIN);
    }
  });
});

describe('superfície Cockpit — tokens --ck-* (WCAG 1.4.3 e 1.4.11)', () => {
  const cockpitCss = readFileSync(
    fileURLToPath(new URL('../src/styles/surfaces/cockpit.css', import.meta.url)),
    'utf8',
  );
  const cockpitBlocks = parseBlocks(cockpitCss);

  const darkCockpitTokens: TokenMap = {};
  for (const block of cockpitBlocks.filter((b) => b.selector === '.cockpit')) {
    Object.assign(darkCockpitTokens, parseDeclarations(block.body));
  }

  const lightCockpitOverrides: TokenMap = {};
  for (const block of cockpitBlocks.filter((b) =>
    /\[data-theme=['"]light['"]\]\s+\.cockpit/.test(b.selector),
  )) {
    Object.assign(lightCockpitOverrides, parseDeclarations(block.body));
  }

  function parseRgbChannels(raw: string): Rgb {
    const match = /^\s*(\d+)\s+(\d+)\s+(\d+)\s*$/.exec(raw);
    if (!match) {
      throw new Error(`Canal RGB inválido em cockpit.css: "${raw}"`);
    }
    return { r: Number(match[1]), g: Number(match[2]), b: Number(match[3]) };
  }

  const cockpitThemes: Array<{ name: string; tokens: TokenMap }> = [
    { name: 'dark', tokens: darkCockpitTokens },
    { name: 'light', tokens: { ...darkCockpitTokens, ...lightCockpitOverrides } },
  ];

  it('define bloco [data-theme="light"] .cockpit com overrides para superfícies e estados τ', () => {
    for (const token of [
      '--ck-canvas',
      '--ck-surface',
      '--ck-elevated',
      '--ck-track',
      '--ck-text',
      '--ck-text-2',
      '--ck-muted',
      '--ck-lemma',
      '--ck-conjecture',
      '--ck-refuted',
      '--ck-pending',
    ]) {
      expect(
        lightCockpitOverrides[token],
        `[data-theme="light"] .cockpit deve definir ${token}`,
      ).toBeDefined();
    }
  });

  for (const theme of cockpitThemes) {
    it(`atinge >= 4.5:1 para todos os textos/estados τ e >= 3.0:1 para --ck-track no tema ${theme.name}`, () => {
      const surfaces = ['--ck-canvas', '--ck-surface', '--ck-elevated'] as const;
      const textTokens = [
        '--ck-text',
        '--ck-text-2',
        '--ck-muted',
        '--ck-lemma',
        '--ck-conjecture',
        '--ck-refuted',
        '--ck-pending',
      ] as const;

      for (const bgToken of surfaces) {
        const bg = parseRgbChannels(theme.tokens[bgToken]);
        for (const fgToken of textTokens) {
          const fg = parseRgbChannels(theme.tokens[fgToken]);
          expect(
            contrastRatio(fg, bg),
            `[${theme.name}] ${fgToken} sobre ${bgToken}`,
          ).toBeGreaterThanOrEqual(TEXT_MIN);
        }

        const track = parseRgbChannels(theme.tokens['--ck-track']);
        expect(
          contrastRatio(track, bg),
          `[${theme.name}] --ck-track sobre ${bgToken}`,
        ).toBeGreaterThanOrEqual(UI_MIN);
      }

      // Badges τ utilizam bg-ck-*/10 sobre --ck-surface
      const surfaceBg = parseRgbChannels(theme.tokens['--ck-surface']);
      for (const tauToken of ['--ck-lemma', '--ck-conjecture', '--ck-refuted', '--ck-pending']) {
        const fg = parseRgbChannels(theme.tokens[tauToken]);
        const tintedBg = compositeOver({ ...fg, a: 0.1 }, surfaceBg);
        expect(
          contrastRatio(fg, tintedBg),
          `[${theme.name}] ${tauToken} sobre ${tauToken}/10 em --ck-surface`,
        ).toBeGreaterThanOrEqual(TEXT_MIN);
      }
    });
  }

  it('usa stroke-ck-track em TriadGauge em vez de stroke-ck-border', () => {
    const cockpitSource = readFileSync(
      fileURLToPath(new URL('../src/cockpit/index.tsx', import.meta.url)),
      'utf8',
    );
    expect(cockpitSource).toContain('stroke-ck-track');
    expect(cockpitSource).not.toContain('stroke-ck-border');
  });
});
