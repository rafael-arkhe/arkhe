import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider, useLiveAnnouncer } from '@arkhe/ui';
import { act } from 'react';
import { describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { VerifierShell } from './VerifierShell';

function LiveAnnouncementProbe() {
  const { announce } = useLiveAnnouncer();
  return (
    <button
      type="button"
      data-testid="probe-announce"
      onClick={() => announce('Verificação concluída com sucesso', 'polite')}
    >
      Anunciar
    </button>
  );
}

describe('VerifierShell', () => {
  it('renderiza o skip link apontando para <main id={mainId} tabIndex={-1}> sem SideNav', () => {
    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <VerifierShell className="ovb-app" mainId="ovb-main" mainClassName="ovb-main">
            <h1>Verificador Web</h1>
          </VerifierShell>
        </ThemeProvider>
      </LocaleProvider>,
    );

    const skipLink = container.querySelector<HTMLAnchorElement>('[data-testid="topnav-skip-link"]');
    const main = container.querySelector<HTMLElement>('main#ovb-main');

    expect(skipLink).not.toBeNull();
    expect(main).not.toBeNull();
    expect(skipLink?.getAttribute('href')).toBe('#ovb-main');
    expect(main?.getAttribute('tabindex')).toBe('-1');
    expect(container.querySelector('[data-testid="topnav-menu-button"]')).toBeNull();

    // O alvo <main> aceita foco programático via tabIndex={-1}
    act(() => {
      main?.focus();
    });
    expect(document.activeElement).toBe(main);

    cleanupAll();
  });

  it('gerencia o estado da gaveta móvel do SideNav, fecha com Escape e restaura o foco ao botão de menu', () => {
    const onSelect = vi.fn();
    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <VerifierShell
            className="app-shell"
            dataSlot="desktop-app"
            mainId="desktop-main"
            mainClassName="app__main"
            sideNav={{
              className: 'app-shell__sidenav',
              items: [
                { id: 'verify', label: 'Verificar' },
                { id: 'gguf', label: 'GGUF' },
              ],
              active: 'verify',
              onSelect,
            }}
          >
            <h1>Verificador Desktop</h1>
          </VerifierShell>
        </ThemeProvider>
      </LocaleProvider>,
    );

    const skipLink = container.querySelector<HTMLAnchorElement>('[data-testid="topnav-skip-link"]');
    const main = container.querySelector<HTMLElement>('main#desktop-main');
    expect(skipLink?.getAttribute('href')).toBe('#desktop-main');
    expect(main?.getAttribute('tabindex')).toBe('-1');

    const menuButton = container.querySelector<HTMLButtonElement>(
      '[data-testid="topnav-menu-trigger"]',
    );
    expect(menuButton).not.toBeNull();
    expect(menuButton?.getAttribute('aria-expanded')).toBe('false');
    const drawerId = menuButton?.getAttribute('aria-controls');
    expect(drawerId).toBeTruthy();

    // Abre a gaveta
    click(menuButton as HTMLElement);
    expect(menuButton?.getAttribute('aria-expanded')).toBe('true');
    const drawer = document.getElementById(drawerId as string);
    expect(drawer).not.toBeNull();
    expect(drawer?.getAttribute('role')).toBe('dialog');

    // Fecha com Escape e valida restauração de foco ao botão acionador
    act(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(menuButton?.getAttribute('aria-expanded')).toBe('false');
    expect(document.activeElement).toBe(menuButton);

    cleanupAll();
  });

  it('propaga anúncios em região live polite dentro do VerifierShell', () => {
    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <VerifierShell mainId="live-main">
              <LiveAnnouncementProbe />
            </VerifierShell>
          </LiveAnnouncerProvider>
        </ThemeProvider>
      </LocaleProvider>,
    );

    const button = container.querySelector<HTMLButtonElement>('[data-testid="probe-announce"]');
    expect(button).not.toBeNull();
    click(button as HTMLElement);

    const politeRegion = container.querySelector('[aria-live="polite"]');
    expect(politeRegion).not.toBeNull();
    expect(politeRegion?.textContent).toContain('Verificação concluída com sucesso');

    cleanupAll();
  });
});
