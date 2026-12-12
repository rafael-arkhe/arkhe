import axe from 'axe-core';
import { act } from 'react';
import { describe, expect, it, vi } from 'vitest';
import type { HeadingTag } from '../src/components/primitives';
import { LangText } from '../src/components/primitives';
import { StatusBadge } from '../src/components/primitives/StatusBadge';
import { Chamber } from '../src/components/shell/Chamber';
import { ModeToggle } from '../src/components/shell/ModeToggle';
import { NAV_TABS, SideNav } from '../src/components/shell/SideNav';
import { TopNav } from '../src/components/shell/TopNav';
import { cleanupAll, click, render } from './render';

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
    const { container } = render(
      <StatusBadge status="verified">[ED25519: ROOT VALIDATED]</StatusBadge>,
    );
    expect(texto(container)).toContain('[ED25519: ROOT VALIDATED]');
  });

  it('expõe o estado em data-status, para o poder isolar', () => {
    const { container } = render(<StatusBadge status="error">falha</StatusBadge>);
    expect(q(container, '[data-slot="status-badge"]').getAttribute('data-status')).toBe('error');
  });

  it('desenha o ponto luminoso nos estados não-terminais, e não no error', () => {
    const pendente = render(<StatusBadge status="pending">pendente</StatusBadge>);
    expect(pendente.container.querySelector('[data-slot="status-badge-dot"]')).not.toBeNull();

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
    expect(texto(container)).toContain('Raiz de confiança validada');
    expect((q(container, '[data-testid="topnav-search"]') as HTMLInputElement).placeholder).toBe(
      'Pesquisar no registro…',
    );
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

  it('usa contorno de controlo opaco e contorno de foco nativo na pesquisa, mantendo o divisor decorativo no header', () => {
    const { container } = render(<TopNav />);
    const header = q(container, '[data-slot="top-nav"]');
    const desktopWrapper = q(container, '[data-testid="topnav-search"]').parentElement!;
    expect(header.className).toContain('border-border-default');
    expect(desktopWrapper.className).toContain('border-border-control');
    expect(desktopWrapper.className).toContain('focus-within-ring');
    expect(desktopWrapper.className).not.toContain('border-border-default');
    expect(desktopWrapper.className).not.toContain('border-border-strong');
    expect(desktopWrapper.className).not.toContain('ring-2');
    expect(desktopWrapper.className).not.toContain('focus-within:ring-');
  });

  it('renderiza ModeToggle com contorno de controlo opaco em mobile e propaga alterações de modo', () => {
    const onModeChange = vi.fn();
    const { container } = render(<TopNav mode="expert" onModeChange={onModeChange} />);
    const modeToggle = q(container, '[data-slot="mode-toggle"]');
    expect(modeToggle.className).toContain('border-border-control');
    expect(modeToggle.className).toContain('hover:border-border-control-strong');
    expect(modeToggle.className).not.toContain('border-border-default');
    expect(q(container, '[data-testid="mode-expert"]').getAttribute('aria-pressed')).toBe('true');
    expect(q(container, '[data-testid="mode-basic"]').getAttribute('aria-pressed')).toBe('false');

    click(q(container, '[data-testid="mode-basic"]'));
    expect(onModeChange).toHaveBeenCalledWith('basic');
  });

  it('abre a pesquisa mobile no botão toggle, aplica focus-ring no fecho e devolve foco ao toggle com Escape', () => {
    const { container } = render(<TopNav />);
    const toggle = q(container, '[data-testid="topnav-search-toggle"]');
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    expect(container.querySelector('[data-testid="topnav-mobile-search"]')).toBeNull();

    click(toggle);
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    const mobileInput = q(container, '[data-testid="topnav-mobile-search"]');
    expect(document.activeElement).toBe(mobileInput);

    const mobileForm = mobileInput.closest('form')!;
    expect(mobileForm.className).toContain('border-border-control');
    expect(mobileForm.className).toContain('focus-within-ring');
    expect(mobileForm.className).not.toContain('border-border-default');
    expect(mobileForm.className).not.toContain('border-border-strong');
    expect(mobileForm.className).not.toContain('ring-2');
    expect(mobileForm.className).not.toContain('focus-within:ring-');

    const closeBtn = q(container, '[data-testid="topnav-mobile-search-close"]');
    expect(closeBtn.className).toContain('border-border-control');
    expect(closeBtn.className).toContain('focus-ring');
    expect(closeBtn.className).not.toContain('border-border-default');
    expect(closeBtn.className).not.toContain('border-border-strong');
    expect(closeBtn.className).not.toContain('ring-2');
    expect(closeBtn.className).not.toContain('focus-visible:ring-');
    expect(closeBtn.className).not.toContain('outline-none');

    act(() => {
      mobileInput.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }),
      );
    });
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    expect(container.querySelector('[data-testid="topnav-mobile-search"]')).toBeNull();
    expect(document.activeElement).toBe(toggle);
  });

  it('usa ícones vectoriais lucide-react distintos com aria-hidden="true" e sem glifos Unicode crus', () => {
    const { container } = render(<TopNav />);
    const text = texto(container);
    for (const glyph of ['◈', '⌕', '▤', '▣']) {
      expect(text).not.toContain(glyph);
    }

    const svgs = [...container.querySelectorAll('svg')];
    expect(svgs.length).toBeGreaterThanOrEqual(5);
    for (const svg of svgs) {
      expect(svg.getAttribute('aria-hidden')).toBe('true');
    }

    // As três ações da barra usam ícones SVG distintos entre si.
    const actionIconMarkup = ['Terminal do sistema', 'Proteção do núcleo', 'Cofre bloqueado'].map(
      (label) => {
        const btn = q(container, `button[aria-label="${label}"]`);
        const svg = q(btn, 'svg');
        expect(svg.getAttribute('aria-hidden')).toBe('true');
        return svg.innerHTML;
      },
    );
    expect(new Set(actionIconMarkup).size).toBe(3);
  });

  it('usa rótulos localizados nas ações sem lang="en" fixo e permite compor LangText em rootLabel (WCAG 3.1.2)', async () => {
    const { container } = render(
      <TopNav
        rootStatus="verified"
        rootLabel={
          <>
            [ED25519: <LangText lang="en">ROOT VALIDATED</LangText>]
          </>
        }
      />,
    );

    const rootBadge = q(container, '[data-testid="topnav-root-status"]');
    expect(rootBadge.textContent).toBe('[ED25519: ROOT VALIDATED]');
    expect(rootBadge.getAttribute('lang')).toBeNull();
    const langSpan = q(rootBadge, 'span[lang="en"]');
    expect(langSpan.textContent).toBe('ROOT VALIDATED');

    for (const label of ['Terminal do sistema', 'Proteção do núcleo', 'Cofre bloqueado']) {
      const btn = q(container, `button[aria-label="${label}"]`);
      expect(btn.getAttribute('lang')).toBeNull();
      expect(btn.getAttribute('title')).toBe(label);
    }

    // Nomes próprios e rótulos em português não recebem lang="en".
    const hitlBadge = q(container, '[data-testid="topnav-hitl"]');
    expect(hitlBadge.getAttribute('lang')).toBeNull();
    expect(hitlBadge.querySelector('[lang="en"]')).toBeNull();

    const results = await axe.run(container, {
      runOnly: { type: 'rule', values: ['valid-lang'] },
    });
    expect(results.violations).toEqual([]);
  });

  it('encaminha Ctrl+K e Cmd+K para a pesquisa desktop ou mobile conforme o viewport', () => {
    const originalMatchMedia = window.matchMedia;
    let isDesktop = true;
    Object.defineProperty(window, 'matchMedia', {
      configurable: true,
      writable: true,
      value: vi.fn().mockImplementation((query: string) => ({
        matches: isDesktop && query === '(min-width: 1024px)',
        media: query,
        onchange: null,
        addListener: vi.fn(),
        removeListener: vi.fn(),
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
        dispatchEvent: vi.fn(),
      })),
    });

    try {
      const { container } = render(<TopNav />);
      const desktopInput = q(container, '[data-testid="topnav-search"]');

      act(() => {
        window.dispatchEvent(
          new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, cancelable: true }),
        );
      });
      expect(document.activeElement).toBe(desktopInput);

      isDesktop = false;
      act(() => {
        window.dispatchEvent(
          new KeyboardEvent('keydown', { key: 'k', metaKey: true, cancelable: true }),
        );
      });
      const mobileInput = q(container, '[data-testid="topnav-mobile-search"]');
      expect(document.activeElement).toBe(mobileInput);
    } finally {
      Object.defineProperty(window, 'matchMedia', {
        configurable: true,
        writable: true,
        value: originalMatchMedia,
      });
    }
  });

  it('remove classes CSS order-* para preservar ordem visual igual à ordem de foco em todos os breakpoints (SC 2.4.3)', () => {
    const { container } = render(<TopNav />);
    const header = q(container, '[data-slot="top-nav"]');
    const elements = [header, ...header.querySelectorAll('*')];
    for (const el of elements) {
      const cls = typeof el.className === 'string' ? el.className : '';
      expect(cls).not.toMatch(/\b(?:lg:)?order-\d+\b/);
    }
  });

  it('renderiza skip link localizado como primeiro elemento focável quando skipToMainHref é definido (SC 2.4.1)', () => {
    const { container } = render(<TopNav skipToMainHref="#ovb-main" />);
    const skipLink = q(container, '[data-testid="topnav-skip-link"]') as HTMLAnchorElement;
    expect(skipLink.tagName).toBe('A');
    expect(skipLink.getAttribute('href')).toBe('#ovb-main');
    expect(skipLink.textContent).toBe('Ir para o conteúdo principal');
    expect(skipLink.className).toContain('sr-only');
    expect(skipLink.className).toContain('focus-visible:not-sr-only');
    expect(skipLink.className).toContain('focus-ring');

    const focusables = container.querySelectorAll(
      'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])',
    );
    expect(focusables[0]).toBe(skipLink);
  });

  it('atualiza --arkhe-header-height via ResizeObserver (altura + 8px) e limpa ao desmontar (SC 2.4.11)', () => {
    let observerCallback: ResizeObserverCallback | null = null;
    const observe = vi.fn();
    const disconnect = vi.fn();
    const OriginalResizeObserver = globalThis.ResizeObserver;

    class MockResizeObserver {
      constructor(cb: ResizeObserverCallback) {
        observerCallback = cb;
      }
      observe = observe;
      unobserve = vi.fn();
      disconnect = disconnect;
    }

    globalThis.ResizeObserver = MockResizeObserver as unknown as typeof ResizeObserver;
    try {
      const { container } = render(<TopNav />);
      const header = q(container, '[data-slot="top-nav"]');
      expect(observe).toHaveBeenCalledWith(header);

      act(() => {
        observerCallback?.(
          [
            {
              target: header,
              contentRect: { height: 96 } as DOMRectReadOnly,
              borderBoxSize: [
                { blockSize: 104, inlineSize: 320 },
              ] as unknown as ResizeObserverSize[],
              contentBoxSize: [] as unknown as ResizeObserverSize[],
              devicePixelContentBoxSize: [] as unknown as ResizeObserverSize[],
            },
          ],
          {} as ResizeObserver,
        );
      });

      expect(document.documentElement.style.getPropertyValue('--arkhe-header-height')).toBe(
        '112px',
      );

      cleanupAll();
      expect(disconnect).toHaveBeenCalledTimes(1);
      expect(document.documentElement.style.getPropertyValue('--arkhe-header-height')).toBe('');
    } finally {
      globalThis.ResizeObserver = OriginalResizeObserver;
    }
  });

  it('suporta configuração leve por slots para o verificador sem quebrar o modo padrão', () => {
    const { container } = render(
      <TopNav
        skipToMainHref="#ovb-main"
        showModeToggle={false}
        showSearch={false}
        navigation={<nav aria-label="Modos">Navegação</nav>}
        statusSlot={<StatusBadge status="verified">Offline</StatusBadge>}
        actions={<button type="button">Ação</button>}
      />,
    );

    expect(container.querySelector('[data-testid="mode-basic"]')).toBeNull();
    expect(container.querySelector('[data-testid="topnav-search"]')).toBeNull();
    expect(container.querySelector('[data-testid="topnav-search-toggle"]')).toBeNull();
    expect(container.querySelector('[data-testid="topnav-root-status"]')).toBeNull();
    expect(texto(container)).toContain('Navegação');
    expect(texto(container)).toContain('Offline');
    expect(texto(container)).toContain('Ação');
  });

  it('usa posicionamento relative abaixo de lg e sticky apenas em lg+ sem classes CSS order-* (SC 2.4.3 / SC 2.4.11)', () => {
    const { container } = render(<TopNav />);
    const header = q(container, '[data-slot="top-nav"]');
    const headerTokens = header.className.split(/\s+/);
    expect(headerTokens).toContain('relative');
    expect(headerTokens).toContain('lg:sticky');
    expect(headerTokens).toContain('lg:top-0');
    expect(headerTokens).not.toContain('sticky');
    expect(headerTokens).not.toContain('top-0');

    // Nenhum filho usa utilitários CSS order-* que divirjam da ordem DOM.
    for (const el of [header, ...header.querySelectorAll('*')]) {
      const cls = el.getAttribute('class') ?? '';
      expect(cls).not.toMatch(/(?:^|\s)(?:[a-z]+:)?order-\d+(?:\s|$)/);
    }

    // Ordem DOM: ModeToggle precede pesquisa, badges e ações à direita.
    const modeBasic = q(container, '[data-testid="mode-basic"]');
    const desktopSearch = q(container, '[data-testid="topnav-search"]');
    const rootStatus = q(container, '[data-testid="topnav-root-status"]');
    const searchToggle = q(container, '[data-testid="topnav-search-toggle"]');
    expect(
      modeBasic.compareDocumentPosition(desktopSearch) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    expect(
      desktopSearch.compareDocumentPosition(rootStatus) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
    expect(
      rootStatus.compareDocumentPosition(searchToggle) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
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

  it('aceita items personalizados e rodapé opcional preservando compatibilidade com NAV_TABS', () => {
    const onSelect = vi.fn();
    const items = [
      { id: 'verify', label: 'Verificação' },
      { id: 'gguf', label: 'Modelo GGUF' },
    ] as const;

    const { container } = render(
      <SideNav
        items={items}
        active="verify"
        onSelect={onSelect}
        footer={<span>WASM Runtime</span>}
      />,
    );

    expect(container.querySelectorAll('button')).toHaveLength(2);
    expect(q(container, '[data-testid="nav-verify"]').getAttribute('aria-current')).toBe('page');
    expect(q(container, '[data-testid="nav-gguf"]').getAttribute('aria-current')).toBeNull();
    expect(container.querySelector('[data-testid="nav-ledger"]')).toBeNull();
    expect(q(container, '[data-slot="side-nav-footer"]').textContent).toContain('WASM Runtime');

    click(q(container, '[data-testid="nav-gguf"]'));
    expect(onSelect).toHaveBeenCalledWith('gguf');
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

  it('permite quebra multilinha no cabeçalho sem truncate (SC 1.4.10 / F102)', () => {
    const { container } = render(
      <Chamber heading="TELEMETRIA DE VERIFICAÇÃO CRIPTOGRÁFICA CONTÍNUA">conteúdo</Chamber>,
    );
    const heading = q(container, 'section[data-slot="chamber"] h2');
    expect(heading.className).not.toContain('truncate');
    expect(heading.className).toContain('break-words');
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
