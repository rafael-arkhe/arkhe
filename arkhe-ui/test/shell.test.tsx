import { act } from 'react';
import axe from 'axe-core';
import { describe, expect, it, vi } from 'vitest';

import { StatusBadge } from '../src/components/primitives/StatusBadge';
import type { HeadingTag } from '../src/components/primitives';
import { Chamber } from '../src/components/shell/Chamber';
import { ModeToggle } from '../src/components/shell/ModeToggle';
import { NAV_TABS, SideNav } from '../src/components/shell/SideNav';
import { TopNav } from '../src/components/shell/TopNav';
import { click, render } from './render';

/**
 * Testes da fundação do blueprint: os componentes que aparecem em todos os
 * ecrãs. Cada teste verifica o que o componente **afirma**, não a sua forma —
 * as classes mudam, o estado não.
 *
 * Sem `@testing-library/react`, como o resto do repositório: `container` e
 * `querySelector` sobre o DOM real do jsdom.
 */

/** Atalho de consulta: o teste falha com uma mensagem clara se não encontrar. */
function q(container: HTMLElement, selector: string): HTMLElement {
  const el = container.querySelector(selector);
  if (!el) throw new Error(`não encontrei ${selector} no DOM`);
  return el as HTMLElement;
}

function texto(container: HTMLElement): string {
  return container.textContent ?? '';
}

describe('StatusBadge', () => {
  it('renderiza o texto entre parênteses rectos, como o blueprint', () => {
    const { container } = render(<StatusBadge status="verified">[ED25519: ROOT VALIDATED]</StatusBadge>);
    expect(texto(container)).toContain('[ED25519: ROOT VALIDATED]');
  });

  it('expõe o estado em data-status, para o poder isolar', () => {
    const { container } = render(<StatusBadge status="error">falha</StatusBadge>);
    expect(q(container, '[data-slot="status-badge"]').getAttribute('data-status')).toBe('error');
  });

  it('desenha o ponto luminoso nos estados não-terminais, e não no error', () => {
    const pendente = render(<StatusBadge status="pending">pendente</StatusBadge>);
    expect(
      pendente.container.querySelector('[data-slot="status-badge-dot"]'),
    ).not.toBeNull();

    // Um estado final que pulsa sugere que ainda está a acontecer.
    const erro = render(<StatusBadge status="error">erro</StatusBadge>);
    expect(erro.container.querySelector('[data-slot="status-badge-dot"]')).toBeNull();
  });

  it('presume pending quando não lhe dão estado', () => {
    const { container } = render(<StatusBadge>sem estado</StatusBadge>);
    expect(q(container, '[data-slot="status-badge"]').getAttribute('data-status')).toBe('pending');
  });

  it('não aplica animação infinita animate-pulse nos pontos de verified e pending', () => {
    const verificado = render(<StatusBadge status="verified">verificado</StatusBadge>);
    const dotVerificado = q(verificado.container, '[data-slot="status-badge-dot"]');
    expect(dotVerificado.className).not.toContain('animate-pulse');

    const pendente = render(<StatusBadge status="pending">pendente</StatusBadge>);
    const dotPendente = q(pendente.container, '[data-slot="status-badge-dot"]');
    expect(dotPendente.className).not.toContain('animate-pulse');
  });
});

describe('ModeToggle', () => {
  it('começa no modo básico e marca-o como activo', () => {
    const { container } = render(<ModeToggle />);
    expect(q(container, '[data-testid="mode-basic"]').getAttribute('aria-pressed')).toBe('true');
    expect(q(container, '[data-testid="mode-expert"]').getAttribute('aria-pressed')).toBe('false');
  });

  it('notifica a mudança de modo quando se clica no Expert', () => {
    const onModeChange = vi.fn();
    const { container } = render(<ModeToggle onModeChange={onModeChange} />);
    click(q(container, '[data-testid="mode-expert"]'));
    expect(onModeChange).toHaveBeenCalledWith('expert');
  });

  it('respeita o modo que lhe passam', () => {
    const { container } = render(<ModeToggle mode="expert" />);
    expect(q(container, '[data-testid="mode-expert"]').getAttribute('aria-pressed')).toBe('true');
  });

  it('usa contorno de foco nativo sem outline-none e respeita alvo mínimo de 32px', () => {
    const { container } = render(<ModeToggle />);
    for (const id of ['mode-basic', 'mode-expert']) {
      const cls = q(container, `[data-testid="${id}"]`).className;
      expect(cls).toContain('focus-ring');
      expect(cls).not.toContain('outline-none');
      expect(cls).toContain('min-h-8');
      expect(cls).toContain('min-w-6');
    }
  });
});

describe('TopNav', () => {
  it('mostra a identidade do sistema', () => {
    const { container } = render(<TopNav />);
    expect(texto(container)).toContain('ARKHE // OS');
  });

  it('desenha sempre os dois badges de integridade, mesmo sem estado', () => {
    // Um espaço vazio onde devia haver prova de integridade é a informação errada.
    const { container } = render(<TopNav />);
    expect(q(container, '[data-testid="topnav-root-status"]').getAttribute('data-status')).toBe(
      'pending',
    );
    expect(q(container, '[data-testid="topnav-hitl"]').getAttribute('data-status')).toBe('pending');
  });

  it('mostra o estado da raiz quando lhe é dado', () => {
    const { container } = render(<TopNav rootStatus="verified" />);
    expect(q(container, '[data-testid="topnav-root-status"]').getAttribute('data-status')).toBe(
      'verified',
    );
  });

  it('entrega a consulta de pesquisa a quem a pediu', () => {
    const onSearch = vi.fn();
    const { container } = render(<TopNav onSearch={onSearch} />);
    const campo = q(container, '[data-testid="topnav-search"]') as HTMLInputElement;
    campo.value = 'leaf_hash=abc';
    campo.closest('form')!.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
    expect(onSearch).toHaveBeenCalledWith('leaf_hash=abc');
  });

  it('usa contorno de controlo opaco e outline nativo na pesquisa desktop e móvel, mantendo o divisor decorativo no header', () => {
    const { container } = render(<TopNav />);
    const header = q(container, '[data-slot="top-nav"]');
    const desktopWrapper = q(container, '[data-testid="topnav-search"]').parentElement!;
    expect(header.className).toContain('border-border-default');
    expect(desktopWrapper.className).toContain('border-border-control');
    expect(desktopWrapper.className).toContain('focus-within:outline-2');
    expect(desktopWrapper.className).toContain('focus-within:outline-offset-2');
    expect(desktopWrapper.className).toContain('focus-within:outline-focus-ring');

    click(q(container, '[data-testid="topnav-search-toggle"]'));
    const mobileForm = q(container, '[data-testid="topnav-mobile-search"]').closest('form')!;
    const mobileClose = q(container, '[data-testid="topnav-mobile-search-close"]');
    expect(mobileForm.className).toContain('border-border-control');
    expect(mobileForm.className).toContain('focus-within:outline-2');
    expect(mobileForm.className).toContain('focus-within:outline-offset-2');
    expect(mobileForm.className).toContain('focus-within:outline-focus-ring');
    expect(mobileClose.className).toContain('focus-ring');
    expect(mobileClose.className).not.toContain('focus-visible:ring-2');
  });

  it('foca a pesquisa desktop com Ctrl+K acima do breakpoint lg', () => {
    const matchMediaSpy = vi.spyOn(window, 'matchMedia').mockImplementation(
      (query) =>
        ({
          matches: query === '(min-width: 1024px)',
          media: query,
          onchange: null,
          addListener: vi.fn(),
          removeListener: vi.fn(),
          addEventListener: vi.fn(),
          removeEventListener: vi.fn(),
          dispatchEvent: vi.fn(),
        }) as unknown as MediaQueryList,
    );

    try {
      const { container } = render(<TopNav />);
      const desktopInput = q(container, '[data-testid="topnav-search"]');
      act(() => {
        window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, cancelable: true }));
      });
      expect(document.activeElement).toBe(desktopInput);
    } finally {
      matchMediaSpy.mockRestore();
    }
  });

  it('alterna a gaveta móvel, actualiza aria-expanded e devolve o foco ao botão com Escape ou ESC', () => {
    const onSearch = vi.fn();
    const { container } = render(<TopNav onSearch={onSearch} />);
    const toggle = q(container, '[data-testid="topnav-search-toggle"]');

    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    expect(toggle.getAttribute('aria-controls')).toBeTruthy();
    expect(container.querySelector('[data-testid="topnav-mobile-search"]')).toBeNull();

    // Abrir pelo botão móvel foca o campo móvel e expõe aria-expanded="true"
    click(toggle);
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    const mobileInput = q(container, '[data-testid="topnav-mobile-search"]') as HTMLInputElement;
    expect(document.activeElement).toBe(mobileInput);

    // Submeter pesquisa móvel dispara onSearch
    mobileInput.value = 'index=42';
    mobileInput.closest('form')!.dispatchEvent(new Event('submit', { cancelable: true, bubbles: true }));
    expect(onSearch).toHaveBeenCalledWith('index=42');

    // Escape fecha a gaveta e devolve o foco ao gatilho
    act(() => {
      mobileInput.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
    });
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    expect(container.querySelector('[data-testid="topnav-mobile-search"]')).toBeNull();
    expect(document.activeElement).toBe(toggle);

    // Ctrl+K abaixo de lg abre a gaveta móvel e foca o campo; botão ESC fecha e devolve o foco
    const matchMediaSpy = vi.spyOn(window, 'matchMedia').mockImplementation(
      (query) =>
        ({
          matches: false,
          media: query,
          onchange: null,
          addListener: vi.fn(),
          removeListener: vi.fn(),
          addEventListener: vi.fn(),
          removeEventListener: vi.fn(),
          dispatchEvent: vi.fn(),
        }) as unknown as MediaQueryList,
    );

    try {
      act(() => {
        window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, cancelable: true }));
      });
      expect(toggle.getAttribute('aria-expanded')).toBe('true');
      expect(document.activeElement).toBe(q(container, '[data-testid="topnav-mobile-search"]'));

      click(q(container, '[data-testid="topnav-mobile-search-close"]'));
      expect(toggle.getAttribute('aria-expanded')).toBe('false');
      expect(document.activeElement).toBe(toggle);
    } finally {
      matchMediaSpy.mockRestore();
    }
  });
});

describe('SideNav', () => {
  it('tem os dez separadores do blueprint', () => {
    expect(NAV_TABS).toHaveLength(10);
    const { container } = render(<SideNav />);
    for (const tab of NAV_TABS) {
      expect(q(container, `[data-testid="nav-${tab.id}"]`).textContent).toBe(tab.label);
    }
  });

  it('marca um só separador como activo', () => {
    const { container } = render(<SideNav active="ledger" />);
    expect(q(container, '[data-testid="nav-ledger"]').getAttribute('aria-current')).toBe('page');
    expect(q(container, '[data-testid="nav-overview"]').getAttribute('aria-current')).toBeNull();
  });

  it('notifica a escolha de um separador', () => {
    const onSelect = vi.fn();
    const { container } = render(<SideNav onSelect={onSelect} />);
    click(q(container, '[data-testid="nav-forensics"]'));
    expect(onSelect).toHaveBeenCalledWith('forensics');
  });

  it('usa contorno de foco nativo sem outline-none nos separadores', () => {
    const { container } = render(<SideNav />);
    for (const tab of NAV_TABS) {
      const cls = q(container, `[data-testid="nav-${tab.id}"]`).className;
      expect(cls).toContain('focus-ring');
      expect(cls).not.toContain('outline-none');
    }
  });
});

describe('Chamber', () => {
  it('renderiza heading como h2 por omissão e liga section via aria-labelledby', () => {
    const { container } = render(<Chamber heading="TELEMETRIA">conteúdo</Chamber>);
    const section = q(container, 'section[data-slot="chamber"]');
    const heading = q(section, 'h2');

    expect(heading.textContent).toBe('TELEMETRIA');
    expect(heading.id).toBeTruthy();
    expect(section.getAttribute('aria-labelledby')).toBe(heading.id);
    expect(section.getAttribute('aria-label')).toBeNull();
  });

  it('respeita headingAs para qualquer tag de h2 a h6', () => {
    const tags: readonly HeadingTag[] = ['h2', 'h3', 'h4', 'h5', 'h6'];
    for (const tag of tags) {
      const { container } = render(
        <Chamber heading={`Módulo ${tag}`} headingAs={tag}>
          corpo
        </Chamber>,
      );
      const section = q(container, 'section[data-slot="chamber"]');
      const heading = q(section, tag);
      expect(heading.textContent).toBe(`Módulo ${tag}`);
      expect(section.getAttribute('aria-labelledby')).toBe(heading.id);
    }
  });

  it('gera IDs únicos quando múltiplos Chambers estão montados', () => {
    const { container } = render(
      <div>
        <Chamber heading="Primeiro">a</Chamber>
        <Chamber heading="Segundo">b</Chamber>
      </div>,
    );
    const sections = [...container.querySelectorAll('section[data-slot="chamber"]')];
    expect(sections).toHaveLength(2);
    const id1 = sections[0].getAttribute('aria-labelledby');
    const id2 = sections[1].getAttribute('aria-labelledby');
    expect(id1).toBeTruthy();
    expect(id2).toBeTruthy();
    expect(id1).not.toBe(id2);
    expect(sections[0].querySelector('h2')!.id).toBe(id1);
    expect(sections[1].querySelector('h2')!.id).toBe(id2);
  });

  it('respeita aria-label explícito sem adicionar aria-labelledby', () => {
    const { container } = render(
      <Chamber heading="TELEMETRIA" aria-label="Painel de telemetria">
        corpo
      </Chamber>,
    );
    const section = q(container, 'section[data-slot="chamber"]');
    expect(section.getAttribute('aria-label')).toBe('Painel de telemetria');
    expect(section.getAttribute('aria-labelledby')).toBeNull();
  });

  it('respeita aria-labelledby explícito sem o sobrescrever', () => {
    const { container } = render(
      <div>
        <span id="external-title">Título externo</span>
        <Chamber heading="TELEMETRIA" aria-labelledby="external-title">
          corpo
        </Chamber>
      </div>,
    );
    const section = q(container, 'section[data-slot="chamber"]');
    expect(section.getAttribute('aria-labelledby')).toBe('external-title');
  });

  it('omite aria-labelledby e elemento de cabeçalho quando heading não é passado', () => {
    const { container } = render(<Chamber>apenas corpo</Chamber>);
    const section = q(container, 'section[data-slot="chamber"]');
    expect(section.getAttribute('aria-labelledby')).toBeNull();
    expect(section.querySelector('h1, h2, h3, h4, h5, h6')).toBeNull();
  });

  it('passa nas regras axe-core de cabeçalhos e landmarks', async () => {
    const { container } = render(
      <main>
        <h1>Arkhe OS</h1>
        <Chamber heading="TELEMETRIA">conteúdo</Chamber>
        <Chamber heading="AUDITORIA">registos</Chamber>
      </main>,
    );

    const results = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: ['heading-order', 'empty-heading', 'landmark-unique', 'region'],
      },
    });
    expect(results.violations).toEqual([]);
  });
});
