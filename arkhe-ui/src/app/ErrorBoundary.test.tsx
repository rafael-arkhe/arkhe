import axe from 'axe-core';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { LocaleProvider } from '../i18n/LocaleProvider';
import { PT_BR } from '../i18n/pt-BR';
import { ErrorBoundary } from './ErrorBoundary';

function ExplodingChild({
  shouldThrow,
  message = 'falha crítica de renderização',
}: {
  shouldThrow: boolean;
  message?: string;
}) {
  if (shouldThrow) {
    throw new Error(message);
  }
  return <p data-testid="recovered-content">Conteúdo recuperado</p>;
}

function ToggleableThrower({
  throwFlag,
  message,
}: {
  throwFlag: { current: boolean };
  message: string;
}) {
  return <ExplodingChild shouldThrow={throwFlag.current} message={message} />;
}

describe('ErrorBoundary', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renderiza os filhos normalmente quando não ocorre erro', () => {
    const { container } = render(
      <ErrorBoundary>
        <ExplodingChild shouldThrow={false} />
      </ErrorBoundary>,
    );

    expect(container.querySelector('[data-testid="recovered-content"]')?.textContent).toBe(
      'Conteúdo recuperado',
    );
    expect(container.querySelector('[role="alert"]')).toBeNull();
  });

  it('apanha excepções de renderização, mostra cartão acessível com detalhes focáveis e permite recuperar e recarregar', () => {
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const onReset = vi.fn();
    const onReload = vi.fn();
    const throwFlag = { current: true };

    const { container } = render(
      <ErrorBoundary onReset={onReset} onReload={onReload}>
        <ToggleableThrower throwFlag={throwFlag} message="TypeError: estado inválido" />
      </ErrorBoundary>,
    );

    const alertCard = container.querySelector('[role="alert"]');
    expect(alertCard).not.toBeNull();
    expect(alertCard?.textContent).toContain('Ocorreu um erro inesperado');
    expect(alertCard?.querySelector('[data-slot="card-title"]')?.tagName).toBe('H1');
    expect(document.title).toBe(PT_BR.app.documentTitles.error);

    const detail = alertCard?.querySelector<HTMLPreElement>('pre.app-failure__detail') ?? null;
    expect(detail).not.toBeNull();
    expect(detail?.textContent).toBe('TypeError: estado inválido');
    expect(detail?.getAttribute('tabindex')).toBe('0');
    expect(detail?.getAttribute('role')).toBe('region');
    detail?.focus();
    expect(document.activeElement).toBe(detail);

    const reloadButton = Array.from(alertCard?.querySelectorAll('button') ?? []).find((btn) =>
      btn.textContent?.includes('Recarregar aplicativo'),
    );
    expect(reloadButton).toBeDefined();
    if (reloadButton) click(reloadButton);
    expect(onReload).toHaveBeenCalledTimes(1);

    const retryButton = Array.from(alertCard?.querySelectorAll('button') ?? []).find((btn) =>
      btn.textContent?.includes('Tentar novamente'),
    );
    expect(retryButton).toBeDefined();

    throwFlag.current = false;
    if (retryButton) click(retryButton);

    expect(onReset).toHaveBeenCalledTimes(1);
    expect(container.querySelector('[role="alert"]')).toBeNull();
    expect(container.querySelector('[data-testid="recovered-content"]')?.textContent).toBe(
      'Conteúdo recuperado',
    );

    consoleErrorSpy.mockRestore();
  });

  it('usa mensagem de recurso quando o erro não tem mensagem legível', () => {
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const { container } = render(
      <ErrorBoundary>
        <ExplodingChild shouldThrow message="   " />
      </ErrorBoundary>,
    );

    const detail = container.querySelector<HTMLPreElement>('pre.app-failure__detail');
    expect(detail?.textContent).toBe('Erro desconhecido durante a renderização.');

    consoleErrorSpy.mockRestore();
  });

  it('usa o catálogo do LocaleProvider ativo (ex.: en)', () => {
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <ErrorBoundary>
          <ExplodingChild shouldThrow message="boom" />
        </ErrorBoundary>
      </LocaleProvider>,
    );

    const alertCard = container.querySelector('[role="alert"]');
    expect(alertCard?.textContent).toContain('An unexpected error occurred');
    expect(alertCard?.textContent).toContain('Try again');
    expect(alertCard?.textContent).toContain('Reload application');
    expect(alertCard?.querySelector('[data-slot="card-title"]')?.tagName).toBe('H1');
    expect(document.title).toBe(EN.app.documentTitles.error);

    consoleErrorSpy.mockRestore();
  });

  it('passa nas regras axe-core de cabeçalho (h1 único e ordem sequencial)', async () => {
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const { container } = render(
      <LocaleProvider>
        <ErrorBoundary>
          <ExplodingChild shouldThrow message="boom" />
        </ErrorBoundary>
      </LocaleProvider>,
    );

    const results = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: ['heading-order', 'empty-heading', 'page-has-heading-one'],
      },
    });
    expect(results.violations).toEqual([]);

    consoleErrorSpy.mockRestore();
  });

  it('renderiza <h1 data-slot="card-title"> dentro de <main> sem violações de hierarquia de cabeçalhos', async () => {
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const { container } = render(
      <ErrorBoundary>
        <ExplodingChild shouldThrow message="render crash" />
      </ErrorBoundary>,
    );

    const heading = container.querySelector('main h1[data-slot="card-title"]');
    expect(heading).not.toBeNull();
    expect(heading?.textContent).toContain('Ocorreu um erro inesperado');

    const results = await axe.run(container, {
      runOnly: { type: 'rule', values: ['heading-order', 'page-has-heading-one', 'empty-heading'] },
    });
    expect(results.violations).toEqual([]);

    consoleErrorSpy.mockRestore();
  });
});
