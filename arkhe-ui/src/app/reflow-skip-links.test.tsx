import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { LocaleProvider, PublicMain, ThemeProvider } from '@arkhe/ui';
import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render } from '../../test/render';
import { DEFAULT_LOCALE, LOCALE_STORAGE_KEY } from '../i18n/types';
import type { VerifyApi } from './verify-adapter';

const mockVerifyApi: VerifyApi = {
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
    fingerprints: [],
    error: null,
  })),
  verifyOvbBundle: vi.fn(async () => ({
    ok: true,
    verdictKind: 'verified' as const,
    passedPhases: 10,
    totalPhases: 10,
    passedChecks: 44,
    totalChecks: 44,
    phases: [],
    receipts: [],
    metadata: {
      formatVersion: 2,
      bundleId: null,
      algorithm: null,
      mmrRoot: null,
      computedMmrRoot: null,
      wasmDigest: null,
      policyDigest: null,
      receiptCount: 0,
      archiveBytes: 0,
    },
    error: null,
  })),
  tamperOvbReceiptByte: vi.fn(async (bundleInput: Uint8Array | Blob) =>
    bundleInput instanceof Uint8Array
      ? bundleInput
      : new Uint8Array(await bundleInput.arrayBuffer()),
  ),
  dispose: vi.fn(),
};

vi.mock('./verify-adapter', () => ({
  loadVerify: vi.fn(async () => mockVerifyApi),
}));

import { DesktopApp } from './DesktopApp';

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

describe('Reflow CSS, skip links e navegação empilhada (DesktopApp e App)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    document.documentElement.lang = DEFAULT_LOCALE;
  });

  it('renderiza o skip link do TopNav apontando para <main id="ovb-main" tabIndex={-1}> no DesktopApp', async () => {
    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <DesktopApp />
        </ThemeProvider>
      </LocaleProvider>,
    );
    await flushMicrotasks();

    const skipLink = container.querySelector<HTMLAnchorElement>('[data-testid="topnav-skip-link"]');
    const main = container.querySelector<HTMLElement>('main#ovb-main');

    expect(skipLink).not.toBeNull();
    expect(main).not.toBeNull();
    expect(skipLink?.getAttribute('href')).toBe('#ovb-main');
    expect(main?.getAttribute('tabindex')).toBe('-1');

    // O skip link aparece antes de <main> na ordem do DOM
    expect(
      (skipLink as HTMLElement).compareDocumentPosition(main as HTMLElement) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();

    // Primeiro elemento focável do shell desktop é o skip link
    const focusables = container.querySelectorAll<HTMLElement>(
      'a[href], button:not([disabled]), select:not([disabled]), input:not([disabled]):not([tabindex="-1"]), [tabindex="0"]',
    );
    expect(focusables[0]).toBe(skipLink);
  });

  it('define regras de flex-wrap, skip link e media query estreita em verifier.css', () => {
    const css = readFileSync(resolve(import.meta.dirname, 'verifier.css'), 'utf8');

    expect(css).toContain('.ovb-skip-link');
    expect(css).toContain('.ovb-skip-link:focus-visible');
    expect(css).toMatch(/\.ovb-topbar__inner\s*\{[^}]*flex-wrap:\s*wrap/s);
    expect(css).toMatch(/\.ovb-topbar__left\s*\{[^}]*flex-wrap:\s*wrap/s);
    expect(css).toMatch(/\.ovb-nav\s*\{[^}]*flex-wrap:\s*wrap/s);
    expect(css).toMatch(/\.ovb-topbar__right\s*\{[^}]*flex-wrap:\s*wrap/s);
    expect(css).toContain('@media (max-width: 639px)');
  });

  it('define grade de coluna única por padrão e barra lateral de 12.5rem a partir de 768px em desktop.css', () => {
    const css = readFileSync(resolve(import.meta.dirname, 'desktop.css'), 'utf8');

    expect(css).toMatch(/\.app-shell__body\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)/s);
    expect(css).toMatch(/\.app-shell__sidenav\s*\{[^}]*width:\s*100%/s);
    expect(css).toContain('@media (min-width: 768px)');
    expect(css).toMatch(
      /@media\s*\(min-width:\s*768px\)\s*\{[\s\S]*grid-template-columns:\s*12\.5rem\s+minmax\(0,\s*1fr\)/,
    );
  });

  it('PublicMain e catedral_dashboard expõem alvo de skip-link com tabIndex=-1', () => {
    const { container } = render(
      <PublicMain>
        <p>Conteúdo principal</p>
      </PublicMain>,
    );

    const main = container.querySelector<HTMLElement>('main#conteudo');
    expect(main).not.toBeNull();
    expect(main?.getAttribute('tabindex')).toBe('-1');

    main?.focus();
    expect(document.activeElement).toBe(main);

    const dashboardHtml = readFileSync(
      resolve(import.meta.dirname, '../../../arkhe-monorepo/web/catedral_dashboard.html'),
      'utf8',
    );
    expect(dashboardHtml).toMatch(/\.skip-link\s*\{/);
    expect(dashboardHtml).toMatch(/\.skip-link:focus-visible\s*\{/);
    expect(dashboardHtml).toMatch(
      /<a\s+class="skip-link"\s+href="#conteudo">Pular para o conteúdo principal<\/a>/,
    );
    expect(dashboardHtml).toMatch(/<main\s+id="conteudo"\s+tabindex="-1">/);

    const skipLinkIndex = dashboardHtml.indexOf('<a class="skip-link" href="#conteudo">');
    const headerIndex = dashboardHtml.indexOf('<header>');
    const mainIndex = dashboardHtml.indexOf('<main id="conteudo" tabindex="-1">');
    expect(skipLinkIndex).toBeGreaterThan(-1);
    expect(headerIndex).toBeGreaterThan(skipLinkIndex);
    expect(mainIndex).toBeGreaterThan(headerIndex);
  });

  it('catedral_dashboard não usa aria-label/aria-labelledby em <div>/<span> sem role e check_dashboard_a11y.mjs audita catedral_dashboard.html em modo fail-closed', () => {
    const dashboardHtml = readFileSync(
      resolve(import.meta.dirname, '../../../arkhe-monorepo/web/catedral_dashboard.html'),
      'utf8',
    );

    // WAI-ARIA 1.2 § generic (Name Prohibited) / WCAG 2.2 SC 4.1.2:
    // <div> e <span> têm papel implícito `generic` e não podem declarar
    // aria-label ou aria-labelledby sem um atributo role explícito.
    const genericNamedTagRegex = /<(div|span)\b([^>]*)>/gi;
    const prohibitedGenericAttrs: string[] = [];
    for (const match of dashboardHtml.matchAll(genericNamedTagRegex)) {
      const attrs = match[2] ?? '';
      const hasAriaName = /\baria-label(?:ledby)?\s*=/i.test(attrs);
      const hasExplicitRole = /\brole\s*=\s*["'][^"']+["']/i.test(attrs);
      if (hasAriaName && !hasExplicitRole) {
        prohibitedGenericAttrs.push(match[0]);
      }
    }
    expect(prohibitedGenericAttrs).toEqual([]);
    expect(dashboardHtml).toMatch(
      /<div\s+class="stats"\s+role="group"\s+aria-label="Resumo de métricas">/,
    );

    const a11yScript = readFileSync(
      resolve(import.meta.dirname, '../../../arkhe-monorepo/tools/ci/check_dashboard_a11y.mjs'),
      'utf8',
    );
    expect(a11yScript).toContain("relPath: 'web/catedral_dashboard.html'");
    expect(a11yScript).not.toContain('packages/catedral_os/');
    expect(a11yScript).not.toContain('sophia-v5/');

    const emptyGuardMatch = a11yScript.match(
      /if\s*\(\s*existingDashboards\.length\s*===\s*0\s*\)\s*\{([\s\S]*?)\}/,
    );
    expect(emptyGuardMatch).not.toBeNull();
    const emptyGuardBody = emptyGuardMatch?.[1] ?? '';
    expect(emptyGuardBody).toContain('process.exit(1)');
    expect(emptyGuardBody).not.toMatch(/\breturn\s*;/);
  });
});
