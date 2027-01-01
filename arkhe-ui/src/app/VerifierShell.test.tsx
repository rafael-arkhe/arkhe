import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider, useLiveAnnouncer } from '@arkhe/ui';
import { act } from 'react';
import { describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { VerifierShell, type VerifierShellTab } from './VerifierShell';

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

const SAMPLE_TABS: readonly VerifierShellTab<'ovb' | 'legacy'>[] = [
  { id: 'ovb', label: 'Verificador OVB', testId: 'nav-tab-ovb' },
  { id: 'legacy', label: 'JSON legado', testId: 'nav-tab-legacy' },
];

describe('VerifierShell', () => {
  it('renderiza o skip link apontando para <main id="ovb-main" tabIndex={-1}> e alterna abas', () => {
    const onTabChange = vi.fn();
    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <VerifierShell
            tabs={SAMPLE_TABS}
            activeTab="ovb"
            onTabChange={onTabChange}
            navAriaLabel="Navegação principal"
          >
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

    // O alvo <main> aceita foco programático via tabIndex={-1}
    act(() => {
      main?.focus();
    });
    expect(document.activeElement).toBe(main);

    const legacyTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-legacy"]');
    expect(legacyTab).not.toBeNull();
    click(legacyTab as HTMLElement);
    expect(onTabChange).toHaveBeenCalledWith('legacy');

    cleanupAll();
  });

  it('propaga anúncios em região live polite dentro do VerifierShell', () => {
    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <LiveAnnouncerProvider>
            <VerifierShell
              tabs={SAMPLE_TABS}
              activeTab="ovb"
              onTabChange={vi.fn()}
              navAriaLabel="Navegação principal"
            >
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

  it('renderiza Top Bar Epistêmica persistente fail-closed e abre Command Palette via Ctrl+K', () => {
    const onExecuteCommand = vi.fn();
    const { container } = render(
      <LocaleProvider>
        <ThemeProvider>
          <VerifierShell
            tabs={SAMPLE_TABS}
            activeTab="ovb"
            onTabChange={vi.fn()}
            onExecuteCommand={onExecuteCommand}
            navAriaLabel="Navegação principal"
          >
            <h1>Verificador Web</h1>
          </VerifierShell>
        </ThemeProvider>
      </LocaleProvider>,
    );

    // Top Bar Epistêmica fail-closed por padrão
    const topBar = container.querySelector('[data-testid="epistemic-top-bar"]');
    expect(topBar).not.toBeNull();
    expect(
      container
        .querySelector('[data-testid="epistemic-tau-badge"]')
        ?.getAttribute('data-epistemic-tau'),
    ).toBe('MISSING');
    expect(
      container
        .querySelector('[data-testid="epistemic-freeze-gate"]')
        ?.getAttribute('data-freeze-gate'),
    ).toBe('NOT_AUTHORIZED');
    expect(
      container
        .querySelector('[data-testid="epistemic-bitllm-health"]')
        ?.getAttribute('data-bitllm-health'),
    ).toBe('OFFLINE');
    expect(
      container
        .querySelector('[data-testid="epistemic-workspace-id"]')
        ?.getAttribute('data-workspace-id'),
    ).toBe('ws-local-default');

    // Abre Command Palette via Ctrl+K
    expect(container.querySelector('[data-testid="command-palette-dialog"]')).toBeNull();
    act(() => {
      window.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, bubbles: true }),
      );
    });

    const dialog = container.querySelector('[data-testid="command-palette-dialog"]');
    expect(dialog).not.toBeNull();
    const combobox = container.querySelector<HTMLInputElement>(
      '[data-testid="command-palette-combobox"]',
    );
    expect(combobox).not.toBeNull();
    expect(combobox?.getAttribute('role')).toBe('combobox');
    expect(combobox?.getAttribute('aria-expanded')).toBe('true');

    // Todas as ações têm requiresAuthority=false (nunca executam autoridade direta)
    const options = container.querySelectorAll('[role="option"]');
    expect(options.length).toBeGreaterThanOrEqual(17);
    for (const option of options) {
      expect(option.getAttribute('data-requires-authority')).toBe('false');
    }

    // Navega por setas e fecha com Escape
    act(() => {
      combobox?.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }));
    });
    expect(options[1]?.getAttribute('aria-selected')).toBe('true');

    act(() => {
      combobox?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(container.querySelector('[data-testid="command-palette-dialog"]')).toBeNull();

    cleanupAll();
  });
});
