import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { AlertBanner, Button, LocaleProvider, TabPanel, ThemeProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('./verify-adapter', () => ({
  loadVerify: vi.fn(),
}));

import { cleanupAll, click, render } from '../../test/render';
import { TrustRootProvider } from './TrustRootProvider';
import { TrustRootSelector } from './TrustRootSelector';
import { VerifierShell } from './VerifierShell';

type ThemeMode = 'dark' | 'light';
type TokenMap = Record<string, string>;

const SRC_ROOT = resolve(process.cwd(), 'src');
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

const TOKENS_CSS = readCssWithImports(resolve(SRC_ROOT, 'tokens/arkhe-tokens.css'));
const VERIFIER_CSS = readFileSync(resolve(SRC_ROOT, 'app/verifier.css'), 'utf8');

const SCOPED_MODULES = [
  {
    name: 'AlertBanner.module.css',
    content: readFileSync(
      resolve(SRC_ROOT, 'components/primitives/AlertBanner.module.css'),
      'utf8',
    ),
  },
  {
    name: 'VerifierShell.module.css',
    content: readFileSync(resolve(SRC_ROOT, 'app/VerifierShell.module.css'), 'utf8'),
  },
  {
    name: 'OvbAuditConsoleTabs.module.css',
    content: readFileSync(resolve(SRC_ROOT, 'app/OvbAuditConsoleTabs.module.css'), 'utf8'),
  },
  {
    name: 'TrustRootSelector.module.css',
    content: readFileSync(resolve(SRC_ROOT, 'app/TrustRootSelector.module.css'), 'utf8'),
  },
] as const;

function parseCssBlocks(css: string): Array<{ selector: string; body: string }> {
  const withoutComments = css.replace(/\/\*[\s\S]*?\*\//g, '');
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

const tokenBlocks = parseCssBlocks(TOKENS_CSS);
const darkTokens: TokenMap = {};
for (const block of tokenBlocks.filter((b) => b.selector === ':root')) {
  Object.assign(darkTokens, parseDeclarations(block.body));
}
const lightOverrides = tokenBlocks
  .filter((b) => /\[data-theme=['"]light['"]\]/.test(b.selector))
  .reduce<TokenMap>((acc, b) => Object.assign(acc, parseDeclarations(b.body)), {});
const lightTokens: TokenMap = { ...darkTokens, ...lightOverrides };

function resolveToken(name: string, tokens: TokenMap, depth = 0): string {
  if (depth > 16) throw new Error(`Ciclo de var() ao resolver ${name}`);
  const raw = tokens[name];
  if (raw === undefined) throw new Error(`Token inexistente: ${name}`);
  const varMatch = /^var\(\s*(--[\w-]+)\s*\)$/.exec(raw);
  if (!varMatch) return raw;
  return resolveToken(varMatch[1], tokens, depth + 1);
}

function hexToRgb(hex: string): { r: number; g: number; b: number } {
  const match = /^#([0-9a-f]{6})$/i.exec(hex);
  if (!match) throw new Error(`Cor hex inválida para contraste: ${hex}`);
  const h = match[1];
  return {
    r: Number.parseInt(h.slice(0, 2), 16),
    g: Number.parseInt(h.slice(2, 4), 16),
    b: Number.parseInt(h.slice(4, 6), 16),
  };
}

function relativeLuminance(hex: string): number {
  const { r, g, b } = hexToRgb(hex);
  const toLinear = (c8: number) => {
    const c = c8 / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * toLinear(r) + 0.7152 * toLinear(g) + 0.0722 * toLinear(b);
}

function contrastRatio(fgHex: string, bgHex: string): number {
  const l1 = relativeLuminance(fgHex);
  const l2 = relativeLuminance(bgHex);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

function applyTheme(theme: ThemeMode): void {
  if (theme === 'light') {
    document.documentElement.setAttribute('data-theme', 'light');
  } else {
    document.documentElement.removeAttribute('data-theme');
  }
}

describe('Verifier chrome CSS Modules, WCAG AA contrast & axe-core accessibility', () => {
  afterEach(() => {
    cleanupAll();
    document.documentElement.removeAttribute('data-theme');
    vi.restoreAllMocks();
  });

  describe('CSS Modules token discipline & global stylesheet hygiene', () => {
    it('removes obsolete global .ovb-tabs, .app-trust-root, and .ovb-warning-banner rules from verifier.css', () => {
      expect(VERIFIER_CSS).not.toMatch(/\.ovb-tabs\b/);
      expect(VERIFIER_CSS).not.toMatch(/\.app-trust-root\b/);
      expect(VERIFIER_CSS).not.toMatch(/\.ovb-warning-banner\b/);
      expect(VERIFIER_CSS).not.toMatch(/var\(\s*--(?:bg-surface|bg-subtle|error)\b/);
    });

    it('uses only Layer 2 semantic tokens in all new CSS Modules', () => {
      for (const mod of SCOPED_MODULES) {
        expect(mod.content, `${mod.name} não deve usar tokens indefinidos`).not.toMatch(
          /var\(\s*--(?:bg-surface|bg-subtle|error)\b/,
        );
        expect(
          mod.content,
          `${mod.name} não deve usar tokens da Camada 1 (--palette-*)`,
        ).not.toMatch(/--palette-/);
        expect(
          mod.content,
          `${mod.name} não deve declarar cores hexadecimais literais`,
        ).not.toMatch(/#[0-9a-f]{3,8}\b/i);
      }
    });

    it.each<readonly [ThemeMode, TokenMap]>([
      ['dark', darkTokens],
      ['light', lightTokens],
    ])(
      'meets WCAG 2.2 AA (>= 4.5:1) for all migrated chrome token pairs in %s theme',
      (_theme, tokens) => {
        const pairs: Array<readonly [string, string, string]> = [
          ['VerifierShell tab inactive', '--text-secondary', '--panel'],
          ['VerifierShell tab hover', '--text-primary', '--panel'],
          ['VerifierShell tab active', '--brand', '--panel'],
          ['OvbAuditConsole tab inactive', '--text-secondary', '--surface'],
          ['OvbAuditConsole tab active', '--brand', '--surface'],
          ['TrustRootSelector toolbar label', '--text-secondary', '--surface'],
          ['TrustRootSelector select text', '--text-primary', '--control'],
          ['TrustRootSelector fingerprint chip', '--text-primary', '--control'],
          ['TrustRootSelector drawer description', '--text-secondary', '--panel'],
          ['TrustRootSelector error banner', '--status-error-fg', '--status-error-bg'],
          ['TrustRootSelector storage notice', '--status-partial-fg', '--status-partial-bg'],
          ['AlertBanner warning title', '--status-partial-fg', '--status-partial-bg'],
          ['AlertBanner warning body', '--text-secondary', '--status-partial-bg'],
          ['AlertBanner error title', '--status-error-fg', '--status-error-bg'],
          ['AlertBanner error body', '--text-secondary', '--status-error-bg'],
        ];

        for (const [label, fgToken, bgToken] of pairs) {
          const fg = resolveToken(fgToken, tokens);
          const bg = resolveToken(bgToken, tokens);
          const ratio = contrastRatio(fg, bg);
          expect(
            ratio,
            `${label} (${fgToken} ${fg} sobre ${bgToken} ${bg})`,
          ).toBeGreaterThanOrEqual(4.5);
        }
      },
    );
  });

  describe.each<ThemeMode>(['dark', 'light'])('axe-core accessibility in %s theme', (theme) => {
    it('renders AlertBanner warning and error variants without axe violations', async () => {
      applyTheme(theme);
      const onManage = vi.fn();

      const { container } = render(
        <LocaleProvider defaultLocale="en">
          <ThemeProvider>
            <AlertBanner
              variant="warning"
              data-testid="test-warning-banner"
              title="Untrusted signer (no authorized trust root)"
              description="Internal integrity checks passed, but the signing key is not authorized."
              action={
                <Button type="button" variant="secondary" size="sm" onClick={onManage}>
                  Manage profiles
                </Button>
              }
            />
            <AlertBanner
              variant="error"
              data-testid="test-error-banner"
              title="Signature verification failed"
              description="The bundle digest does not match the signed payload."
            />
          </ThemeProvider>
        </LocaleProvider>,
      );

      const warning = container.querySelector('[data-testid="test-warning-banner"]');
      const error = container.querySelector('[data-testid="test-error-banner"]');
      expect(warning?.getAttribute('role')).toBe('status');
      expect(warning?.getAttribute('data-variant')).toBe('warning');
      expect(error?.getAttribute('role')).toBe('alert');
      expect(error?.getAttribute('data-variant')).toBe('error');

      const btn = container.querySelector('button');
      expect(btn).not.toBeNull();
      click(btn as HTMLButtonElement);
      expect(onManage).toHaveBeenCalledTimes(1);

      const results = await axe.run(container);
      expect(results.violations).toEqual([]);
    });

    it('renders VerifierShell with scoped underline tabs without axe violations', async () => {
      applyTheme(theme);
      const onTabChange = vi.fn();

      const { container } = render(
        <LocaleProvider defaultLocale="en">
          <ThemeProvider>
            <VerifierShell
              tabs={[
                { id: 'ovb', label: 'Offline Verifier' },
                { id: 'legacy', label: 'Legacy Attestation' },
              ]}
              activeTab="ovb"
              onTabChange={onTabChange}
              navAriaLabel="Verifier navigation"
            >
              <TabPanel value="ovb">
                <h1>Offline Verifier</h1>
              </TabPanel>
              <TabPanel value="legacy">
                <h1>Legacy Attestation</h1>
              </TabPanel>
            </VerifierShell>
          </ThemeProvider>
        </LocaleProvider>,
      );

      const tabList = container.querySelector('[role="tablist"]');
      expect(tabList).not.toBeNull();
      expect(tabList?.className).not.toContain('ovb-tabs');

      const legacyTab = container.querySelector<HTMLButtonElement>(
        '[data-testid="nav-tab-legacy"]',
      );
      expect(legacyTab).not.toBeNull();
      click(legacyTab as HTMLButtonElement);
      expect(onTabChange).toHaveBeenCalledWith('legacy');

      const results = await axe.run(container);
      expect(results.violations).toEqual([]);
    });

    it('renders TrustRootSelector collapsed and expanded without axe violations', async () => {
      applyTheme(theme);

      const { container } = render(
        <LocaleProvider defaultLocale="en">
          <ThemeProvider>
            <TrustRootProvider>
              <TrustRootSelector
                collapsible
                defaultExpanded
                storageNotice="Using session-only profile storage."
                validation={{
                  ok: true,
                  keyCount: 2,
                  fingerprints: ['ed25519:7a9f…c41e', 'ed25519:3b2d…890a'],
                  error: null,
                }}
              />
            </TrustRootProvider>
          </ThemeProvider>
        </LocaleProvider>,
      );

      const root = container.querySelector('[data-testid="trust-root-selector"]');
      expect(root).not.toBeNull();
      expect(root?.className).not.toContain('app-trust-root');

      const badge = container.querySelector('[data-testid="trust-root-validation-badge"]');
      expect(badge?.getAttribute('data-slot')).toBe('badge');

      const results = await axe.run(container);
      expect(results.violations).toEqual([]);
    });
  });
});
