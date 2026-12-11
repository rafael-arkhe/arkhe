import axe from 'axe-core';
import { act } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { THEME_STORAGE_KEY, ThemeProvider, ThemeToggle, useTheme } from '../src/components/shell';
import { cleanupAll, click, render } from './render';

function q(container: HTMLElement, selector: string): HTMLElement {
  const el = container.querySelector(selector);
  if (!el) throw new Error(`não encontrei ${selector} no DOM`);
  return el as HTMLElement;
}

function mockMatchMedia(initialLight: boolean) {
  let matches = initialLight;
  const listeners = new Set<(event: MediaQueryListEvent) => void>();

  const mql = {
    get matches() {
      return matches;
    },
    media: '(prefers-color-scheme: light)',
    onchange: null,
    addEventListener: vi.fn((event: string, listener: (e: MediaQueryListEvent) => void) => {
      if (event === 'change') listeners.add(listener);
    }),
    removeEventListener: vi.fn((event: string, listener: (e: MediaQueryListEvent) => void) => {
      if (event === 'change') listeners.delete(listener);
    }),
    addListener: vi.fn(),
    removeListener: vi.fn(),
    dispatchEvent: vi.fn(),
  };

  Object.defineProperty(window, 'matchMedia', {
    configurable: true,
    writable: true,
    value: vi.fn().mockReturnValue(mql),
  });

  return {
    setLight(nextLight: boolean) {
      matches = nextLight;
      const event = { matches: nextLight, media: mql.media } as MediaQueryListEvent;
      for (const listener of listeners) {
        listener(event);
      }
    },
  };
}

function ThemeConsumer() {
  const { theme, resolvedTheme, setTheme } = useTheme();
  return (
    <div>
      <span data-testid="pref">{theme}</span>
      <span data-testid="resolved">{resolvedTheme}</span>
      <button type="button" data-testid="set-light" onClick={() => setTheme('light')}>
        light
      </button>
      <button type="button" data-testid="set-dark" onClick={() => setTheme('dark')}>
        dark
      </button>
      <button type="button" data-testid="set-system" onClick={() => setTheme('system')}>
        system
      </button>
    </div>
  );
}

describe('ThemeProvider, useTheme e ThemeToggle', () => {
  const originalMatchMedia = window.matchMedia;

  beforeEach(() => {
    window.localStorage.clear();
    delete document.documentElement.dataset.theme;
  });

  afterEach(() => {
    Object.defineProperty(window, 'matchMedia', {
      configurable: true,
      writable: true,
      value: originalMatchMedia,
    });
    window.localStorage.clear();
    delete document.documentElement.dataset.theme;
  });

  it('sincroniza data-theme com prefers-color-scheme: light e reage a mudanças do sistema', () => {
    const media = mockMatchMedia(true);

    const { container } = render(
      <ThemeProvider>
        <ThemeConsumer />
      </ThemeProvider>,
    );

    expect(container.querySelector('[data-testid="pref"]')?.textContent).toBe('system');
    expect(container.querySelector('[data-testid="resolved"]')?.textContent).toBe('light');
    expect(document.documentElement.dataset.theme).toBe('light');

    act(() => {
      media.setLight(false);
    });

    expect(container.querySelector('[data-testid="resolved"]')?.textContent).toBe('dark');
    expect(document.documentElement.dataset.theme).toBe('dark');
  });

  it('persiste a escolha em localStorage e restaura ao remontar', () => {
    mockMatchMedia(false);

    const first = render(
      <ThemeProvider>
        <ThemeToggle />
      </ThemeProvider>,
    );

    expect(document.documentElement.dataset.theme).toBe('dark');
    expect(
      first.container.querySelector('[data-testid="theme-system"]')?.getAttribute('aria-pressed'),
    ).toBe('true');

    click(q(first.container, '[data-testid="theme-light"]'));
    expect(document.documentElement.dataset.theme).toBe('light');
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('light');
    expect(
      first.container.querySelector('[data-testid="theme-light"]')?.getAttribute('aria-pressed'),
    ).toBe('true');

    cleanupAll();
    delete document.documentElement.dataset.theme;

    const second = render(
      <ThemeProvider>
        <ThemeToggle />
      </ThemeProvider>,
    );

    expect(document.documentElement.dataset.theme).toBe('light');
    expect(
      second.container.querySelector('[data-testid="theme-light"]')?.getAttribute('aria-pressed'),
    ).toBe('true');
  });

  it('lança erro claro quando useTheme é chamado fora de ThemeProvider', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      expect(() => render(<ThemeConsumer />)).toThrow(/ThemeProvider/);
    } finally {
      spy.mockRestore();
    }
  });

  it('ThemeToggle usa contorno de foco nativo, ícones decorativos aria-hidden e passa no axe-core', async () => {
    mockMatchMedia(false);

    const { container } = render(
      <ThemeProvider>
        <ThemeToggle />
      </ThemeProvider>,
    );

    for (const id of ['theme-system', 'theme-light', 'theme-dark']) {
      const btn = q(container, `[data-testid="${id}"]`);
      expect(btn.className).toContain('focus-ring');
      expect(btn.className).not.toContain('outline-none');
      const svg = btn.querySelector('svg');
      expect(svg).not.toBeNull();
      expect(svg?.getAttribute('aria-hidden')).toBe('true');
    }

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('ThemeToggle funciona em modo controlado e sem ThemeProvider', () => {
    mockMatchMedia(false);
    const onThemeChange = vi.fn();

    const controlled = render(<ThemeToggle theme="dark" onThemeChange={onThemeChange} />);
    expect(
      controlled.container
        .querySelector('[data-testid="theme-dark"]')
        ?.getAttribute('aria-pressed'),
    ).toBe('true');
    click(q(controlled.container, '[data-testid="theme-light"]'));
    expect(onThemeChange).toHaveBeenCalledWith('light');

    const standalone = render(<ThemeToggle />);
    click(q(standalone.container, '[data-testid="theme-light"]'));
    expect(document.documentElement.dataset.theme).toBe('light');
  });
});
