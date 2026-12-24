import { readdirSync, readFileSync } from 'node:fs';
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

  it('catedral_dashboard.html e todos os i18n/templates/catedral/*.tpl.html não usam aria-label/aria-labelledby em <div>/<span> sem role explícito (WCAG 2.2 SC 4.1.2)', () => {
    const repoRoot = resolve(import.meta.dirname, '../../..');
    const templatesDir = resolve(repoRoot, 'i18n/templates/catedral');
    const templateFiles = readdirSync(templatesDir)
      .filter((name) => name.endsWith('.tpl.html'))
      .sort();

    expect(templateFiles).toContain('catedral_dashboard.tpl.html');

    const findNamedGenericElements = (source: string): string[] => {
      const violations: string[] = [];
      const tagRe = /<(div|span)\b([^>]*)>/gi;
      for (const match of source.matchAll(tagRe)) {
        const attrs = match[2] ?? '';
        if (!/\baria-label(?:ledby)?\s*=/i.test(attrs)) {
          continue;
        }
        const roleMatch = attrs.match(/\brole\s*=\s*["']([^"']+)["']/i);
        const roleValue = roleMatch?.[1]?.trim().toLowerCase() ?? '';
        if (!roleValue || ['generic', 'none', 'presentation'].includes(roleValue)) {
          violations.push(match[0]);
        }
      }
      return violations;
    };

    const dashboardHtmlPath = resolve(repoRoot, 'arkhe-monorepo/web/catedral_dashboard.html');
    const dashboardHtml = readFileSync(dashboardHtmlPath, 'utf8');
    expect(dashboardHtml).toMatch(
      /<div\s+class="stats"\s+role="group"\s+aria-label="Resumo de métricas">/,
    );
    expect(findNamedGenericElements(dashboardHtml)).toEqual([]);

    for (const fileName of templateFiles) {
      const templateContent = readFileSync(resolve(templatesDir, fileName), 'utf8');
      expect(
        findNamedGenericElements(templateContent),
        `Elemento genérico com aria-label/aria-labelledby sem role explícito em ${fileName}`,
      ).toEqual([]);
      if (fileName === 'catedral_dashboard.tpl.html') {
        expect(templateContent).toMatch(
          /<div\s+class="stats"\s+role="group"\s+aria-label="\{\{t "catedral\.web\.metrics_summary_aria"\}\}">/,
        );
      }
    }
  });

  it('check_dashboard_a11y.mjs audita web/catedral_dashboard.html em modo fail-closed e dashboard-a11y.yml monitora o template fonte', () => {
    const repoRoot = resolve(import.meta.dirname, '../../..');
    const checkerScript = readFileSync(
      resolve(repoRoot, 'arkhe-monorepo/tools/ci/check_dashboard_a11y.mjs'),
      'utf8',
    );

    expect(checkerScript).toContain("relPath: 'web/catedral_dashboard.html'");
    expect(checkerScript).not.toContain('clareira_fractal.html');
    expect(checkerScript).not.toContain('sophia-v5/dashboard/templates/dashboard.html');
    expect(checkerScript).not.toContain('v280/dashboard.html');
    expect(checkerScript).not.toContain('skipping WCAG 2.2 AA dashboard check');
    expect(checkerScript).toMatch(/missingDashboards\.length\s*>\s*0[\s\S]*process\.exit\(1\)/);

    const workflowYml = readFileSync(
      resolve(repoRoot, '.github/workflows/dashboard-a11y.yml'),
      'utf8',
    );
    const prPathsMatch = workflowYml.match(/pull_request:\s*\n\s*paths:\s*\n([\s\S]*?)\n\s*push:/);
    const pushPathsMatch = workflowYml.match(
      /push:\s*\n\s*paths:\s*\n([\s\S]*?)\n\s*workflow_dispatch:/,
    );
    expect(prPathsMatch?.[1]).toContain('i18n/templates/catedral/catedral_dashboard.tpl.html');
    expect(pushPathsMatch?.[1]).toContain('i18n/templates/catedral/catedral_dashboard.tpl.html');
  });
});
