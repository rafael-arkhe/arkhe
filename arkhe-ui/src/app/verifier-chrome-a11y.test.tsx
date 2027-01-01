import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import {
  AlertBanner,
  Button,
  Card,
  LiveAnnouncerProvider,
  LocaleProvider,
  TabPanel,
  ThemeProvider,
} from '@arkhe/ui';
import axe from 'axe-core';
import { act, useEffect } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

const mockLoadVerify = vi.hoisted(() => vi.fn());

vi.mock('./verify-adapter', () => ({
  loadVerify: () => mockLoadVerify(),
}));

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import type { SupportedLocale } from '../i18n/types';
import { ActiveTrustRootStrip } from './ActiveTrustRootStrip';
import { App } from './App';
import { type GgufSessionModel, GgufWorkbenchView } from './GgufWorkbenchView';
import * as ggufAdapter from './gguf-adapter';
import { OvbAuditConsole } from './OvbAuditConsole';
import { TrustRootProvider, useTrustRoots } from './TrustRootProvider';
import { TrustRootSelector } from './TrustRootSelector';
import type { TrustRootProfile } from './trust-root-store';
import { VerifierShell } from './VerifierShell';
import { TrustSignerDialog } from './verification/TrustSignerDialog';
import type { VerifyApi } from './verify-adapter';
import type { OvbVerificationReport } from './verify-protocol';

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
const DESKTOP_CSS = readFileSync(resolve(SRC_ROOT, 'app/desktop.css'), 'utf8');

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

function setInputValue(input: HTMLInputElement, value: string): void {
  const nativeSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
  act(() => {
    nativeSetter?.call(input, value);
    input.dispatchEvent(new Event('input', { bubbles: true }));
  });
}

function SessionTrustRootStripHarness() {
  const { createSessionProfile } = useTrustRoots();
  useEffect(() => {
    createSessionProfile(
      'partner-roots.json',
      JSON.stringify(['1111111111111111111111111111111111111111111111111111111111111111']),
      true,
    );
  }, [createSessionProfile]);

  return <ActiveTrustRootStrip testIdPrefix="gguf-active-trust-root" onOpenTrustRoots={vi.fn()} />;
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

    it.each<readonly [ThemeMode, TokenMap]>([
      ['dark', darkTokens],
      ['light', lightTokens],
    ])(
      'meets WCAG 2.2 SC 1.4.11 (>= 3:1) for .ovb-diag-code--link border against --panel in %s theme',
      (_theme, tokens) => {
        const verifierBlocks = parseCssBlocks(VERIFIER_CSS);
        const linkBlock = verifierBlocks.find((b) => b.selector === '.ovb-diag-code--link');
        expect(linkBlock).toBeDefined();
        expect(linkBlock?.body).toMatch(/border-color:\s*var\(--border-control\)/);

        const borderColor = resolveToken('--border-control', tokens);
        const panelBg = resolveToken('--panel', tokens);
        const ratio = contrastRatio(borderColor, panelBg);
        expect(
          ratio,
          `.ovb-diag-code--link (--border-control ${borderColor} on --panel ${panelBg})`,
        ).toBeGreaterThanOrEqual(3);
      },
    );

    it('meets WCAG 2.2 SC 2.5.8 (>= 1.5rem / 24px) minimum target size on diagnostic link, disclosure triggers, and GGUF sidebar clear button', () => {
      const verifierBlocks = parseCssBlocks(VERIFIER_CSS);
      const desktopBlocks = parseCssBlocks(DESKTOP_CSS);
      const linkBlock = verifierBlocks.find((b) => b.selector === '.ovb-diag-code--link');
      const triggerBlock = verifierBlocks.find(
        (b) => b.selector === '.ovb-diag-disclosure__trigger',
      );
      const parityTriggerBlock = verifierBlocks.find(
        (b) => b.selector === '.ovb-trust-root-strip__parity-trigger',
      );
      const verifierClearBtn = verifierBlocks.find(
        (b) => b.selector === '.gguf-sidebar__clear-btn',
      );
      const desktopClearBtn = desktopBlocks.find((b) => b.selector === '.gguf-sidebar__clear-btn');

      expect(linkBlock?.body).toMatch(/min-height:\s*1\.5rem/);
      expect(linkBlock?.body).toMatch(/min-width:\s*1\.5rem/);
      expect(triggerBlock?.body).toMatch(/min-height:\s*1\.5rem/);
      expect(triggerBlock?.body).toMatch(/min-width:\s*1\.5rem/);
      expect(parityTriggerBlock?.body).toMatch(/min-height:\s*1\.5rem/);
      expect(parityTriggerBlock?.body).toMatch(/min-width:\s*1\.5rem/);
      expect(VERIFIER_CSS).not.toMatch(/\.ovb-trust-root-strip__parity--dismissed\b/);
      expect(VERIFIER_CSS).not.toMatch(/\.ovb-trust-root-strip__parity[^,{]*:hover/);
      expect(verifierClearBtn?.body).toMatch(/min-height:\s*1\.5rem/);
      expect(verifierClearBtn?.body).toMatch(/min-width:\s*1\.5rem/);
      expect(desktopClearBtn?.body).toMatch(/min-height:\s*1\.5rem/);
      expect(desktopClearBtn?.body).toMatch(/min-width:\s*1\.5rem/);
    });

    it('styles .app-chamber__field input with --border-control, min-height >= 1.5rem, and :focus-visible in verifier.css (WCAG 2.2 SC 1.4.11 & SC 2.5.8)', () => {
      const verifierBlocks = parseCssBlocks(VERIFIER_CSS);
      const inputBlock = verifierBlocks.find((b) => b.selector === '.app-chamber__field input');
      const focusBlock = verifierBlocks.find(
        (b) => b.selector === '.app-chamber__field input:focus-visible',
      );

      expect(inputBlock).toBeDefined();
      expect(inputBlock?.body).toMatch(/border:\s*1px\s+solid\s+var\(\s*--border-control\s*\)/);

      const minHeightMatch = /min-height:\s*([0-9]+(?:\.[0-9]+)?)rem/.exec(inputBlock?.body ?? '');
      expect(minHeightMatch).not.toBeNull();
      expect(Number(minHeightMatch?.[1])).toBeGreaterThanOrEqual(1.5);

      expect(focusBlock).toBeDefined();
      expect(focusBlock?.body).toMatch(/outline:\s*2px\s+solid\s+var\(\s*--focus-ring\s*\)/);
    });

    it('forbids opacity dimming on stale/overridden cards in verifier.css and desktop.css and removes bespoke trust-root/reverify button classes from verifier.css', () => {
      const verifierBlocks = parseCssBlocks(VERIFIER_CSS);
      const desktopBlocks = parseCssBlocks(DESKTOP_CSS);
      const staleCardBlock = verifierBlocks.find((b) => b.selector === '.app-result-card--stale');
      const staleGgufBodyBlock = verifierBlocks.find(
        (b) => b.selector === '.gguf-verdict-card__body--stale',
      );
      const desktopOverriddenStripBlock = desktopBlocks.find(
        (b) => b.selector === '.ovb-trust-root-strip--overridden',
      );
      const desktopStaleCardBlock = desktopBlocks.find(
        (b) => b.selector === '.gguf-verdict-card--stale',
      );
      const desktopStaleGgufBodyBlock = desktopBlocks.find(
        (b) => b.selector === '.gguf-verdict-card__body--stale',
      );

      expect(staleCardBlock).toBeDefined();
      expect(staleCardBlock?.body).not.toMatch(/\bopacity\s*:/);
      expect(staleCardBlock?.body).toMatch(/border-style:\s*dashed/);
      expect(staleCardBlock?.body).toMatch(/var\(\s*--border-stale\s*\)/);
      expect(staleCardBlock?.body).toMatch(/var\(\s*--surface-stale\s*\)/);
      expect(staleCardBlock?.body).not.toMatch(/--palette-|#[0-9a-f]{3,8}\b/i);

      expect(staleGgufBodyBlock).toBeDefined();
      expect(staleGgufBodyBlock?.body).not.toMatch(/\bopacity\s*:/);
      expect(staleGgufBodyBlock?.body).toMatch(/var\(\s*--surface-stale\s*\)/);
      expect(staleGgufBodyBlock?.body).not.toMatch(/--palette-|#[0-9a-f]{3,8}\b/i);

      expect(desktopOverriddenStripBlock).toBeDefined();
      expect(desktopOverriddenStripBlock?.body).not.toMatch(/\bopacity\s*:/);
      expect(desktopOverriddenStripBlock?.body).toMatch(/var\(\s*--border-stale\s*\)/);
      expect(desktopOverriddenStripBlock?.body).toMatch(/var\(\s*--surface-stale\s*\)/);

      expect(desktopStaleCardBlock).toBeDefined();
      expect(desktopStaleCardBlock?.body).not.toMatch(/\bopacity\s*:/);
      expect(desktopStaleCardBlock?.body).toMatch(/var\(\s*--border-stale\s*\)/);
      expect(desktopStaleCardBlock?.body).toMatch(/var\(\s*--surface-stale\s*\)/);

      expect(desktopStaleGgufBodyBlock).toBeDefined();
      expect(desktopStaleGgufBodyBlock?.body).not.toMatch(/\bopacity\s*:/);
      expect(desktopStaleGgufBodyBlock?.body).toMatch(/var\(\s*--surface-stale\s*\)/);

      expect(VERIFIER_CSS).not.toMatch(/\.ovb-trust-root-strip__secondary-btn\b/);
      expect(VERIFIER_CSS).not.toMatch(/\.gguf-verdict-card__reverify-btn\b/);
    });

    it.each<readonly [ThemeMode, TokenMap]>([
      ['dark', darkTokens],
      ['light', lightTokens],
    ])(
      'meets WCAG 2.2 SC 1.4.3 and SC 1.4.11 contrast targets for stale tokens and Button boundaries in %s theme',
      (_theme, tokens) => {
        const checks: Array<readonly [string, string, string, number]> = [
          ['--border-stale on --panel', '--border-stale', '--panel', 3],
          ['--border-stale on --surface', '--border-stale', '--surface', 3],
          ['--text-primary on --surface-stale', '--text-primary', '--surface-stale', 4.5],
          ['--text-secondary on --surface-stale', '--text-secondary', '--surface-stale', 4.5],
          ['--text-muted on --surface-stale', '--text-muted', '--surface-stale', 5.9],
          ['--border-control on --panel', '--border-control', '--panel', 3.67],
          ['--border-control on --control', '--border-control', '--control', 3.08],
          [
            '--border-control on --status-partial-bg',
            '--border-control',
            '--status-partial-bg',
            3.28,
          ],
          ['--text-primary on --control', '--text-primary', '--control', 14.27],
          ['--text-primary on --control-strong', '--text-primary', '--control-strong', 4.5],
        ];

        for (const [label, fgToken, bgToken, minimum] of checks) {
          const fg = resolveToken(fgToken, tokens);
          const bg = resolveToken(bgToken, tokens);
          const ratio = contrastRatio(fg, bg);
          expect(
            Number(ratio.toFixed(2)),
            `${label} (${fgToken} ${fg} sobre ${bgToken} ${bg}, ratio=${ratio.toFixed(4)})`,
          ).toBeGreaterThanOrEqual(minimum);
        }
      },
    );

    it('renders @arkhe/ui Card stale state with data-stale, dashed --border-stale, and --surface-stale without opacity', () => {
      const { container } = render(
        <Card stale data-testid="stale-primitive-card">
          Stale report body
        </Card>,
      );

      const card = container.querySelector<HTMLDivElement>('[data-testid="stale-primitive-card"]');
      expect(card).not.toBeNull();
      expect(card?.getAttribute('data-slot')).toBe('card');
      expect(card?.getAttribute('data-stale')).toBe('true');
      expect(card?.className).toContain('border-dashed');
      expect(card?.className).toContain('border-border-stale');
      expect(card?.className).toContain('bg-surface-stale');
      expect(card?.className).not.toMatch(/\bopacity-/);
    });
  });

  describe('Cross-locale WCAG 2.5.3 Label-in-Name contracts', () => {
    const LOCALE_CASES = [
      ['en', EN],
      ['pt-BR', PT_BR],
      ['pt-PT', PT_PT],
    ] as const;

    const TAMPER_REPORT: OvbVerificationReport = {
      ok: true,
      verdictKind: 'verified',
      passedPhases: 1,
      totalPhases: 1,
      passedChecks: 1,
      totalChecks: 1,
      phases: [
        {
          number: 8,
          key: 'afir_receipts',
          label: '8. AFiR receipts',
          ok: true,
          passedChecks: 1,
          totalChecks: 1,
          checks: [],
          error: null,
        },
      ],
      receipts: [
        {
          index: 0,
          path: 'receipts/04.cbor',
          receiptId: 'AFIR-04',
          blake3Hex: 'a'.repeat(64),
          expectedBlake3Hex: 'a'.repeat(64),
          ok: true,
          error: null,
        },
      ],
      metadata: {
        formatVersion: 2,
        bundleId: 'b'.repeat(64),
        algorithm: 'ML-DSA-65 / BLAKE3',
        mmrRoot: 'c'.repeat(64),
        computedMmrRoot: 'c'.repeat(64),
        wasmDigest: 'd'.repeat(64),
        policyDigest: 'e'.repeat(64),
        receiptCount: 1,
        archiveBytes: 2048,
      },
      error: null,
    };

    it.each(LOCALE_CASES)(
      'starts topbar pillAriaLabel with pillLabel and receiptTamperAriaLabel with receiptTamperAction in %s',
      (locale: SupportedLocale, catalog) => {
        const profileName = catalog.trustRoots.presets.officialName;
        const pillVisible = catalog.trustRoots.topbar.pillLabel(profileName);
        const pillAccessible = catalog.trustRoots.topbar.pillAriaLabel(profileName);
        expect(pillAccessible.startsWith(pillVisible)).toBe(true);

        const tamperVisible = catalog.app.ovb.receiptTamperAction;
        const tamperAccessible = catalog.app.ovb.receiptTamperAriaLabel('receipts/04.cbor');
        expect(tamperAccessible.startsWith(tamperVisible)).toBe(true);

        const { container } = render(
          <LocaleProvider defaultLocale={locale}>
            <ThemeProvider>
              <LiveAnnouncerProvider>
                <TrustRootProvider>
                  <VerifierShell
                    tabs={[{ id: 'ovb', label: 'OVB' }]}
                    activeTab="ovb"
                    onTabChange={vi.fn()}
                    navAriaLabel="Verifier navigation"
                    onOpenTrustRoots={vi.fn()}
                  >
                    <TabPanel value="ovb">
                      <OvbAuditConsole
                        bundleName="demo.ovb"
                        report={TAMPER_REPORT}
                        verifying={false}
                        disabled={false}
                        tamperedReceiptIndex={null}
                        catalog={catalog}
                        onSimulateTamper={vi.fn()}
                        onRestoreOriginal={vi.fn()}
                      />
                    </TabPanel>
                  </VerifierShell>
                </TrustRootProvider>
              </LiveAnnouncerProvider>
            </ThemeProvider>
          </LocaleProvider>,
        );

        const pillBtn = container.querySelector<HTMLButtonElement>(
          '[data-testid="trust-root-topbar-trigger"]',
        );
        expect(pillBtn).not.toBeNull();
        const renderedPillLabel = pillBtn?.textContent?.trim() ?? '';
        expect(renderedPillLabel).toBe(pillVisible);
        expect(pillBtn?.getAttribute('aria-label')?.startsWith(renderedPillLabel)).toBe(true);

        const receiptsTab = container.querySelector<HTMLButtonElement>(
          '[data-testid="tab-receipts"]',
        );
        if (receiptsTab) click(receiptsTab);

        const tamperBtn = container.querySelector<HTMLButtonElement>(
          '[data-testid="btn-tamper-receipt-0"]',
        );
        expect(tamperBtn).not.toBeNull();
        expect(tamperBtn?.textContent?.trim()).toBe(tamperVisible);
        expect(tamperBtn?.getAttribute('aria-label')?.startsWith(tamperVisible)).toBe(true);
      },
    );

    it.each([
      {
        caseName: 'malformed trust root JSON',
        trustRootJson: '{invalid',
        signerPublicKey: 'ab'.repeat(32),
        expectedMessage: PT_BR.app.ovb.trustSignerModal.invalidTrustRootJsonError,
      },
      {
        caseName: 'empty signer public key',
        trustRootJson: '[]',
        signerPublicKey: '   ',
        expectedMessage: PT_BR.app.ovb.trustSignerModal.emptySignerKeyError,
      },
      {
        caseName: 'non-array trust root JSON',
        trustRootJson: '{"keys":[]}',
        signerPublicKey: 'ab'.repeat(32),
        expectedMessage: PT_BR.app.ovb.trustSignerModal.trustRootMustBeArrayError,
      },
    ])(
      'localizes TrustSignerDialog merge error in pt-BR for $caseName without English literals',
      ({ trustRootJson, signerPublicKey, expectedMessage }) => {
        const activeProfile: TrustRootProfile = {
          id: 'custom-profile',
          name: 'Perfil personalizado',
          description: 'Perfil de teste',
          trustRootJson,
          readonly: false,
          scope: 'custom',
        };
        const validateTrustRoot = vi.fn();

        const { container } = render(
          <LocaleProvider defaultLocale="pt-BR">
            <ThemeProvider>
              <TrustSignerDialog
                open
                signerPublicKey={signerPublicKey}
                signerKeyFingerprint={'cd'.repeat(32)}
                activeProfile={activeProfile}
                storageAvailable
                catalog={PT_BR}
                validateTrustRoot={validateTrustRoot}
                onCreateProfile={vi.fn()}
                onUpdateProfileJson={vi.fn()}
                onClose={vi.fn()}
              />
            </ThemeProvider>
          </LocaleProvider>,
        );

        const oobCheckbox = container.querySelector<HTMLInputElement>(
          '[data-testid="trust-signer-oob-checkbox"]',
        );
        expect(oobCheckbox).not.toBeNull();
        if (oobCheckbox) click(oobCheckbox);

        const confirmBtn = container.querySelector<HTMLButtonElement>(
          '[data-testid="btn-trust-signer-confirm"]',
        );
        expect(confirmBtn).not.toBeNull();
        if (confirmBtn) click(confirmBtn);

        const errorBanner = container.querySelector<HTMLDivElement>(
          '[data-testid="trust-signer-error"]',
        );
        expect(errorBanner).not.toBeNull();
        expect(errorBanner?.getAttribute('role')).toBe('alert');
        const renderedText = errorBanner?.textContent?.trim() ?? '';
        expect(renderedText).toBe(expectedMessage);
        expect(renderedText).not.toContain('Invalid trust root JSON.');
        expect(renderedText).not.toContain('Signer public key is empty.');
        expect(renderedText).not.toContain('Trust root JSON must be an array');
        expect(validateTrustRoot).not.toHaveBeenCalled();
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

    it('renders TrustSignerDialog with @arkhe/ui Input, required/invalid ARIA error linkage, and zero axe violations', async () => {
      applyTheme(theme);

      const activeProfile: TrustRootProfile = {
        id: 'official-release',
        name: 'Official Arkhe Release',
        description: 'Built-in preset',
        trustRootJson: '[]',
        readonly: true,
        scope: 'preset',
      };
      const validateTrustRoot = vi.fn().mockResolvedValue({
        ok: true,
        keyCount: 1,
        fingerprints: ['cd'.repeat(32)],
        error: null,
      });
      const onCreateProfile = vi.fn();

      const { container } = render(
        <LocaleProvider defaultLocale="en">
          <ThemeProvider>
            <TrustSignerDialog
              open
              signerPublicKey={'ab'.repeat(32)}
              signerKeyFingerprint={'cd'.repeat(32)}
              activeProfile={activeProfile}
              storageAvailable
              catalog={EN}
              validateTrustRoot={validateTrustRoot}
              onCreateProfile={onCreateProfile}
              onUpdateProfileJson={vi.fn()}
              onClose={vi.fn()}
            />
          </ThemeProvider>
        </LocaleProvider>,
      );

      const nameInput = container.querySelector<HTMLInputElement>(
        '[data-testid="trust-signer-profile-name-input"]',
      );
      expect(nameInput).not.toBeNull();
      expect(nameInput?.getAttribute('data-slot')).toBe('input');
      expect(nameInput?.className).toContain('border-border-control');
      expect(nameInput?.className).toContain('focus-ring');
      expect(nameInput?.className).not.toContain('ovb-trust-signer-modal__input');
      expect(nameInput?.required).toBe(true);
      expect(nameInput?.getAttribute('aria-required')).toBe('true');
      expect(nameInput?.getAttribute('aria-invalid')).toBeNull();
      expect(nameInput?.getAttribute('aria-describedby')).toBeNull();

      // Clear profile name, confirm out-of-band verification, and submit to trigger validation error.
      if (nameInput) setInputValue(nameInput, '   ');

      const oobCheckbox = container.querySelector<HTMLInputElement>(
        '[data-testid="trust-signer-oob-checkbox"]',
      );
      expect(oobCheckbox).not.toBeNull();
      if (oobCheckbox) click(oobCheckbox);

      const confirmBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-trust-signer-confirm"]',
      );
      expect(confirmBtn).not.toBeNull();
      expect(confirmBtn?.disabled).toBe(false);
      if (confirmBtn) click(confirmBtn);

      const errorBanner = container.querySelector<HTMLDivElement>(
        '[data-testid="trust-signer-error"]',
      );
      expect(errorBanner).not.toBeNull();
      expect(errorBanner?.getAttribute('role')).toBe('alert');
      const errorId = errorBanner?.getAttribute('id');
      expect(errorId).toBeTruthy();
      expect(nameInput?.getAttribute('aria-invalid')).toBe('true');
      expect(nameInput?.getAttribute('aria-describedby')).toBe(errorId);
      expect(validateTrustRoot).not.toHaveBeenCalled();
      expect(onCreateProfile).not.toHaveBeenCalled();

      const results = await axe.run(container);
      expect(results.violations).toEqual([]);
    });

    it('renders GgufWorkbenchView metadata search with @arkhe/ui Input, Tabs, polite live regions, and zero axe violations', async () => {
      applyTheme(theme);
      const sampleModel: GgufSessionModel = {
        id: '/models/llama.gguf',
        inspection: {
          path: '/models/llama.gguf',
          bytes: 8 * 1024 * 1024,
          digest_hex: '11'.repeat(32),
          header: {
            ok: true,
            magic_ok: true,
            available_bytes: 8 * 1024 * 1024,
            version: 3,
            tensor_count: 32,
            metadata_kv_count: 1,
            error: null,
          },
          metadata_entries: [
            {
              key: 'general.architecture',
              value_type: 'string',
              value: 'llama',
              truncated: false,
            },
          ],
          metadata_truncated: false,
          metadata_error: null,
        },
        attestationReport: null,
        attestationError: null,
        attestationJson: '',
      };

      const { container } = render(
        <LocaleProvider defaultLocale="en">
          <ThemeProvider>
            <LiveAnnouncerProvider>
              <GgufWorkbenchView
                models={[sampleModel]}
                selectedModelId={sampleModel.id}
                onAddOrUpdateModel={vi.fn()}
                onSelectModel={vi.fn()}
                defaultTrustRootJson="[]"
                isNativeAvailable
              />
            </LiveAnnouncerProvider>
          </ThemeProvider>
        </LocaleProvider>,
      );

      const metadataTab = container.querySelector<HTMLButtonElement>(
        '[data-testid="gguf-tab-metadata"]',
      );
      expect(metadataTab).not.toBeNull();
      if (metadataTab) click(metadataTab);

      expect(metadataTab?.getAttribute('data-slot')).toBe('tab');
      expect(metadataTab?.getAttribute('aria-selected')).toBe('true');
      expect(metadataTab?.className).toContain('aria-selected:border-border-control');
      expect(metadataTab?.className).toContain('focus-ring');
      expect(metadataTab?.className).not.toContain('gguf-tabs__btn');
      expect(metadataTab?.className).not.toContain('gguf-tabs__btn--active');

      const searchInput = container.querySelector<HTMLInputElement>(
        '[data-testid="gguf-kv-search"]',
      );
      expect(searchInput).not.toBeNull();
      expect(searchInput?.getAttribute('data-slot')).toBe('input');
      expect(searchInput?.className).toContain('border-border-control');
      expect(searchInput?.className).toContain('focus-ring');

      const countSummary = container.querySelector<HTMLSpanElement>(
        '[data-testid="gguf-kv-count-summary"]',
      );
      expect(countSummary).not.toBeNull();
      expect(countSummary?.getAttribute('role')).toBe('status');
      expect(countSummary?.getAttribute('aria-live')).toBe('polite');
      expect(countSummary?.getAttribute('aria-atomic')).toBe('true');

      // Type a non-matching query and verify empty-match feedback is rendered inside a role="status" live region.
      if (searchInput) setInputValue(searchInput, 'no-such-metadata-key');

      const emptyStatus = container.querySelector<HTMLDivElement>(
        '[data-testid="gguf-kv-empty-status"]',
      );
      expect(emptyStatus).not.toBeNull();
      expect(emptyStatus?.getAttribute('role')).toBe('status');
      expect(emptyStatus?.getAttribute('aria-live')).toBe('polite');
      expect(emptyStatus?.textContent).toContain(EN.app.ggufWorkbench.metadataNoMatch);
      expect(countSummary?.textContent).toBe(EN.app.ggufWorkbench.metadataCountSummary(0, 1));

      const results = await axe.run(container);
      expect(results.violations).toEqual([]);
    });

    it('renders ActiveTrustRootStrip session actions and stale GgufWorkbenchView reverify with @arkhe/ui Button (border-border-control + focus-ring) and zero axe violations', async () => {
      applyTheme(theme);

      const { container: stripContainer } = render(
        <LocaleProvider defaultLocale="en">
          <ThemeProvider>
            <TrustRootProvider>
              <SessionTrustRootStripHarness />
            </TrustRootProvider>
          </ThemeProvider>
        </LocaleProvider>,
      );

      const promoteBtn = stripContainer.querySelector<HTMLButtonElement>(
        '[data-testid="gguf-active-trust-root-promote-btn"]',
      );
      const switchBackBtn = stripContainer.querySelector<HTMLButtonElement>(
        '[data-testid="gguf-active-trust-root-switch-back-btn"]',
      );

      for (const btn of [promoteBtn, switchBackBtn]) {
        expect(btn).not.toBeNull();
        expect(btn?.getAttribute('data-slot')).toBe('button');
        expect(btn?.className).toContain('border-border-control');
        expect(btn?.className).toContain('focus-ring');
      }

      const stripAxe = await axe.run(stripContainer);
      expect(stripAxe.violations).toEqual([]);

      const staleModel: GgufSessionModel = {
        id: '/models/llama.gguf',
        inspection: {
          path: '/models/llama.gguf',
          bytes: 8 * 1024 * 1024,
          digest_hex: '11'.repeat(32),
          header: {
            ok: true,
            magic_ok: true,
            available_bytes: 8 * 1024 * 1024,
            version: 3,
            tensor_count: 32,
            metadata_kv_count: 1,
            error: null,
          },
          metadata_entries: [
            {
              key: 'general.architecture',
              value_type: 'string',
              value: 'llama',
              truncated: false,
            },
          ],
          metadata_truncated: false,
          metadata_error: null,
        },
        attestationReport: {
          ok: true,
          header: {
            ok: true,
            magic_ok: true,
            available_bytes: 8 * 1024 * 1024,
            version: 3,
            tensor_count: 32,
            metadata_kv_count: 1,
            error: null,
          },
          model_digest_hex: '11'.repeat(32),
          declared_payload_digest_hex: '11'.repeat(32),
          link: {
            ok: true,
            expected_hex: '11'.repeat(32),
            computed_hex: '11'.repeat(32),
            error: null,
          },
          payload_is_model: false,
          binding_mode: 'streaming_digest',
          attestation: {
            ok: true,
            sha256: true,
            signature: true,
            inclusion: true,
            quorum: true,
            error: null,
          },
          error: null,
        },
        attestationError: null,
        attestationJson: '{"ok":true}',
        verifiedInputsSnapshot: {
          attestationJson: '{"ok":true}',
          trustRootJson: '["old-root"]',
        },
      };

      const { container: ggufContainer } = render(
        <LocaleProvider defaultLocale="en">
          <ThemeProvider>
            <LiveAnnouncerProvider>
              <GgufWorkbenchView
                models={[staleModel]}
                selectedModelId={staleModel.id}
                onAddOrUpdateModel={vi.fn()}
                onSelectModel={vi.fn()}
                defaultTrustRootJson='["new-root"]'
                isNativeAvailable
              />
            </LiveAnnouncerProvider>
          </ThemeProvider>
        </LocaleProvider>,
      );

      const attestationTab = ggufContainer.querySelector<HTMLButtonElement>(
        '[data-testid="gguf-tab-attestation"]',
      );
      expect(attestationTab).not.toBeNull();
      if (attestationTab) click(attestationTab);

      const verdictCard = ggufContainer.querySelector<HTMLDivElement>(
        '[data-testid="gguf-attestation-verdict"]',
      );
      expect(verdictCard?.getAttribute('data-stale')).toBe('true');

      const reverifyBtn = ggufContainer.querySelector<HTMLButtonElement>(
        '[data-testid="btn-reverify-gguf-attestation"]',
      );
      expect(reverifyBtn).not.toBeNull();
      expect(reverifyBtn?.getAttribute('data-slot')).toBe('button');
      expect(reverifyBtn?.className).toContain('border-border-control');
      expect(reverifyBtn?.className).toContain('focus-ring');

      const ggufAxe = await axe.run(ggufContainer);
      expect(ggufAxe.violations).toEqual([]);
    });

    it('exposes an accessible name on the GGUF streaming progressbar and passes axe with zero violations', async () => {
      applyTheme(theme);

      let resolveStream!: (value: ggufAdapter.InspectionResult) => void;
      const pendingStream = new Promise<ggufAdapter.InspectionResult>((resolve) => {
        resolveStream = resolve;
      });
      const inspectSpy = vi
        .spyOn(ggufAdapter, 'inspectGgufFile')
        .mockReturnValueOnce(pendingStream);

      const { container } = render(
        <LocaleProvider defaultLocale="pt-BR">
          <ThemeProvider>
            <LiveAnnouncerProvider>
              <GgufWorkbenchView
                models={[]}
                selectedModelId={null}
                onAddOrUpdateModel={vi.fn()}
                onSelectModel={vi.fn()}
                defaultTrustRootJson="[]"
                isNativeAvailable={false}
              />
            </LiveAnnouncerProvider>
          </ThemeProvider>
        </LocaleProvider>,
      );

      const loadSampleBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="btn-load-sample-gguf-sidebar"]',
      );
      expect(loadSampleBtn).not.toBeNull();
      if (loadSampleBtn) click(loadSampleBtn);

      const progressbar = container.querySelector<HTMLDivElement>(
        '[data-testid="gguf-stream-progress"] [role="progressbar"]',
      );
      expect(progressbar).not.toBeNull();
      const labelledBy = progressbar?.getAttribute('aria-labelledby');
      expect(labelledBy).toBeTruthy();
      const labelEl = labelledBy ? container.querySelector(`[id="${labelledBy}"]`) : null;
      expect(labelEl).not.toBeNull();
      expect(labelEl?.textContent?.trim().length).toBeGreaterThan(0);

      const results = await axe.run(container);
      expect(results.violations).toEqual([]);

      await act(async () => {
        resolveStream({ kind: 'cancelled' });
        await pendingStream;
      });
      inspectSpy.mockRestore();
    });
  });

  describe('WASM status live region, focusable technical details, and retry recovery', () => {
    function createDeferred<T>() {
      let resolve!: (value: T) => void;
      let reject!: (reason?: unknown) => void;
      const promise = new Promise<T>((res, rej) => {
        resolve = res;
        reject = rej;
      });
      return { promise, resolve, reject };
    }

    function makeMinimalVerifyApi(): VerifyApi {
      return {
        verifyAttestation: vi.fn(async () => ({
          ok: true,
          sha256: true,
          signature: true,
          inclusion: true,
          quorum: true,
          error: null,
        })),
        validateTrustRoot: vi.fn(async () => ({
          ok: true,
          keyCount: 1,
          fingerprints: ['aaaa…bbbb'],
          error: null,
        })),
        verifyOvbBundle: vi.fn(async () => ({
          ok: true,
          verdictKind: 'verified' as const,
          passedPhases: 1,
          totalPhases: 1,
          passedChecks: 1,
          totalChecks: 1,
          phases: [],
          receipts: [],
          metadata: {
            formatVersion: 2,
            bundleId: 'a'.repeat(64),
            algorithm: 'ML-DSA-65 / BLAKE3',
            mmrRoot: 'b'.repeat(64),
            computedMmrRoot: 'b'.repeat(64),
            wasmDigest: null,
            policyDigest: null,
            receiptCount: 0,
            archiveBytes: 64,
          },
          error: null,
        })),
        tamperOvbReceiptByte: vi.fn(async () => new Uint8Array([1])),
        dispose: vi.fn(),
      };
    }

    it('keeps WASM status live region mounted across loading -> failed -> retry -> ready with focusable TechnicalDetails and zero axe violations', async () => {
      mockLoadVerify.mockReset();
      const firstAttempt = createDeferred<VerifyApi>();
      const secondAttempt = createDeferred<VerifyApi>();
      const thirdAttempt = createDeferred<VerifyApi>();
      mockLoadVerify
        .mockReturnValueOnce(firstAttempt.promise)
        .mockReturnValueOnce(secondAttempt.promise)
        .mockReturnValueOnce(thirdAttempt.promise);

      const { container } = render(
        <LocaleProvider defaultLocale="pt-BR">
          <ThemeProvider>
            <LiveAnnouncerProvider>
              <App />
            </LiveAnnouncerProvider>
          </ThemeProvider>
        </LocaleProvider>,
      );

      const badgeLiveRegion = container.querySelector<HTMLDivElement>(
        '.ovb-header__badges[role="status"][aria-live="polite"]',
      );
      expect(badgeLiveRegion).not.toBeNull();
      expect(container.querySelector('[data-testid="wasm-status-badge"]')?.textContent).toContain(
        PT_BR.app.ovb.wasmLoading,
      );

      // 1. Reject with empty Error -> localized fallback + focusable TechnicalDetails
      await act(async () => {
        firstAttempt.reject(new Error('   '));
        await firstAttempt.promise.catch(() => {});
      });

      expect(container.querySelector('.ovb-header__badges')).toBe(badgeLiveRegion);
      expect(container.querySelector('[data-testid="wasm-status-badge"]')?.textContent).toContain(
        PT_BR.app.ovb.wasmFailed,
      );

      const alertCard = container.querySelector<HTMLElement>('main [role="alert"]');
      expect(alertCard).not.toBeNull();
      const trigger = alertCard?.querySelector<HTMLButtonElement>('.app-tech-details__trigger');
      const panel = alertCard?.querySelector<HTMLDivElement>('.app-tech-details__panel');
      expect(trigger?.getAttribute('aria-expanded')).toBe('false');
      expect(panel?.hidden).toBe(true);

      if (trigger) click(trigger);
      expect(trigger?.getAttribute('aria-expanded')).toBe('true');
      expect(panel?.hidden).toBe(false);

      const detail = alertCard?.querySelector<HTMLPreElement>('pre.app-failure__detail');
      expect(detail).not.toBeNull();
      expect(detail?.getAttribute('tabindex')).toBe('0');
      expect(detail?.getAttribute('role')).toBe('region');
      expect(detail?.getAttribute('aria-label')).toBe(PT_BR.app.wasmFailedCard.detailsAriaLabel);
      detail?.focus();
      expect(document.activeElement).toBe(detail);

      const failedAxe = await axe.run(container);
      expect(failedAxe.violations).toEqual([]);

      // 2. Retry -> rejects with non-Error string
      const retryBtn = Array.from(alertCard?.querySelectorAll('button') ?? []).find((btn) =>
        btn.textContent?.includes(PT_BR.app.wasmFailedCard.retryButton),
      );
      expect(retryBtn).toBeDefined();
      if (retryBtn) click(retryBtn);
      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(mockLoadVerify).toHaveBeenCalledTimes(2);
      expect(container.querySelector('main [role="alert"]')).toBeNull();

      await act(async () => {
        secondAttempt.reject('falha de rede sem Error');
        await secondAttempt.promise.catch(() => {});
      });

      const secondDetail = container.querySelector<HTMLPreElement>(
        'main [role="alert"] pre.app-failure__detail',
      );
      expect(secondDetail?.textContent).toBe('falha de rede sem Error');

      // 3. Retry -> resolves ready, badge live region node stays mounted
      const secondRetryBtn = Array.from(
        container.querySelectorAll<HTMLButtonElement>('main [role="alert"] button'),
      ).find((btn) => btn.textContent?.includes(PT_BR.app.wasmFailedCard.retryButton));
      if (secondRetryBtn) click(secondRetryBtn);
      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(mockLoadVerify).toHaveBeenCalledTimes(3);

      await act(async () => {
        thirdAttempt.resolve(makeMinimalVerifyApi());
        await thirdAttempt.promise;
      });

      expect(container.querySelector('.ovb-header__badges')).toBe(badgeLiveRegion);
      expect(container.querySelector('[data-testid="wasm-status-badge"]')?.textContent).toContain(
        PT_BR.app.ovb.wasmReady,
      );
      expect(container.querySelector('main [role="alert"]')).toBeNull();
    });
  });
});
