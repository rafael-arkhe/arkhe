/**
 * Custom Elements agnósticos de framework do @arkhe/ui para consumo direto
 * em aplicações Angular 21 (preflight, melodic-lab) ou HTML estático.
 *
 * Consomem apenas as variáveis CSS de `@arkhe/ui/tokens.css`, preservando
 * alternância entre tema escuro/claro e CSP offline estrito.
 */

export type ArkheElementStatus = 'verified' | 'partial' | 'pending' | 'error';

const STATUS_VARS: Record<ArkheElementStatus, { bg: string; fg: string; border: string }> = {
  verified: {
    bg: 'var(--status-verified-bg, #0d2b28)',
    fg: 'var(--status-verified-fg, #2dd4bf)',
    border: 'var(--status-verified-border, #0d2b28)',
  },
  partial: {
    bg: 'var(--status-partial-bg, #2a2110)',
    fg: 'var(--status-partial-fg, #fbbf24)',
    border: 'var(--status-partial-border, #2a2110)',
  },
  pending: {
    bg: 'var(--status-pending-bg, #232327)',
    fg: 'var(--status-pending-fg, #d4d4d8)',
    border: 'var(--status-pending-border, #232327)',
  },
  error: {
    bg: 'var(--status-error-bg, #2c1419)',
    fg: 'var(--status-error-fg, #fb7185)',
    border: 'var(--status-error-border, #2c1419)',
  },
};

function getHtmlElementBase(): typeof HTMLElement {
  if (typeof globalThis.HTMLElement !== 'undefined') {
    return globalThis.HTMLElement;
  }
  return class {} as unknown as typeof HTMLElement;
}

const BaseHTMLElement = getHtmlElementBase();

/**
 * `<arkhe-status-badge status="verified|partial|pending|error">Texto</arkhe-status-badge>`
 */
export class ArkheStatusBadgeElement extends BaseHTMLElement {
  static get observedAttributes(): string[] {
    return ['status'];
  }

  connectedCallback(): void {
    this.render();
  }

  attributeChangedCallback(): void {
    this.render();
  }

  private render(): void {
    const raw = (this.getAttribute('status') ?? 'pending').toLowerCase();
    const status: ArkheElementStatus =
      raw === 'verified' || raw === 'partial' || raw === 'error' ? raw : 'pending';
    const tokens = STATUS_VARS[status];
    const root = this.shadowRoot ?? this.attachShadow({ mode: 'open' });
    root.innerHTML = `<style>
      :host {
        display: inline-flex;
        align-items: center;
        gap: 0.375rem;
        border-radius: 9999px;
        border: 1px solid ${tokens.border};
        background-color: ${tokens.bg};
        color: ${tokens.fg};
        padding: 0.125rem 0.5rem;
        font-family: var(--font-sans, system-ui, sans-serif);
        font-size: 0.75rem;
        font-weight: 500;
        line-height: 1.25;
      }
    </style><slot></slot>`;
  }
}

/**
 * `<arkhe-shell-bar title="Arkhe Preflight">`
 */
export class ArkheShellBarElement extends BaseHTMLElement {
  static get observedAttributes(): string[] {
    return ['title', 'subtitle'];
  }

  connectedCallback(): void {
    this.render();
  }

  attributeChangedCallback(): void {
    this.render();
  }

  private render(): void {
    const title = this.getAttribute('title') ?? 'Arkhe';
    const subtitle = this.getAttribute('subtitle') ?? '';
    const root = this.shadowRoot ?? this.attachShadow({ mode: 'open' });
    root.innerHTML = `<style>
      :host {
        display: block;
        background-color: var(--panel, #18181b);
        color: var(--text-primary, #fafafa);
        border-bottom: 1px solid var(--border-strong, rgba(255, 255, 255, 0.12));
        font-family: var(--font-sans, system-ui, sans-serif);
      }
      .bar {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 1rem;
        min-height: 3.5rem;
        padding: 0 1.25rem;
      }
      .brand {
        display: inline-flex;
        align-items: baseline;
        gap: 0.625rem;
      }
      .title {
        font-size: 0.9375rem;
        font-weight: 600;
        color: var(--text-primary, #fafafa);
      }
      .subtitle {
        font-size: 0.75rem;
        color: var(--text-secondary, #a1a1aa);
      }
      .actions {
        display: inline-flex;
        align-items: center;
        gap: 0.5rem;
      }
    </style><header class="bar"><div class="brand"><span class="title"></span><span class="subtitle"></span></div><div class="actions"><slot></slot></div></header>`;
    const titleEl = root.querySelector('.title');
    const subtitleEl = root.querySelector('.subtitle');
    if (titleEl) titleEl.textContent = title;
    if (subtitleEl) subtitleEl.textContent = subtitle;
  }
}

/**
 * `<arkhe-theme-toggle>` — alterna `data-theme="dark"|"light"` no documento.
 */
export class ArkheThemeToggleElement extends BaseHTMLElement {
  private button: HTMLButtonElement | null = null;
  private themeObserver: MutationObserver | null = null;

  private handleClick = (): void => {
    if (typeof document === 'undefined' || !document.documentElement) return;
    const html = document.documentElement;
    const current = html.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
    const next = current === 'light' ? 'dark' : 'light';
    html.setAttribute('data-theme', next);
    this.dispatchEvent(
      new CustomEvent('arkhe-theme-change', { detail: { theme: next }, bubbles: true }),
    );
    this.syncState();
  };

  connectedCallback(): void {
    const btn = this.ensureDom();
    if (btn) {
      btn.removeEventListener('click', this.handleClick);
      btn.addEventListener('click', this.handleClick);
    }
    this.syncState();
    this.themeObserver?.disconnect();
    this.themeObserver = null;
    if (
      typeof MutationObserver !== 'undefined' &&
      typeof document !== 'undefined' &&
      document.documentElement
    ) {
      this.themeObserver = new MutationObserver(() => {
        this.syncState();
      });
      this.themeObserver.observe(document.documentElement, {
        attributes: true,
        attributeFilter: ['data-theme'],
      });
    }
  }

  disconnectedCallback(): void {
    this.themeObserver?.disconnect();
    this.themeObserver = null;
    this.button?.removeEventListener('click', this.handleClick);
  }

  private ensureDom(): HTMLButtonElement | null {
    if (this.button && this.shadowRoot?.contains(this.button)) {
      return this.button;
    }
    const root = this.shadowRoot ?? this.attachShadow({ mode: 'open' });
    let btn = root.querySelector('button');
    if (!btn) {
      root.innerHTML = `<style>
      button {
        display: inline-flex;
        align-items: center;
        justify-content: center;
        min-height: 2.25rem;
        padding: 0.375rem 0.75rem;
        border-radius: var(--radius-control, 0.375rem);
        border: 1px solid var(--border-control, #71717a);
        background-color: var(--control, #27272a);
        color: var(--text-primary, #fafafa);
        font-family: var(--font-sans, system-ui, sans-serif);
        font-size: 0.8125rem;
        font-weight: 500;
        cursor: pointer;
      }
      button:focus-visible {
        outline: 2px solid var(--focus-ring, #22d3ee);
        outline-offset: 2px;
      }
    </style><button type="button">Tema claro</button>`;
      btn = root.querySelector('button');
    }
    this.button = btn;
    return btn;
  }

  private syncState(): void {
    const btn = this.button ?? this.ensureDom();
    if (!btn) return;
    const isLight =
      typeof document !== 'undefined' &&
      document.documentElement?.getAttribute('data-theme') === 'light';
    btn.setAttribute('aria-pressed', isLight ? 'true' : 'false');
  }
}

export function registerArkheElements(): void {
  if (typeof customElements === 'undefined') return;
  if (!customElements.get('arkhe-status-badge')) {
    customElements.define('arkhe-status-badge', ArkheStatusBadgeElement);
  }
  if (!customElements.get('arkhe-shell-bar')) {
    customElements.define('arkhe-shell-bar', ArkheShellBarElement);
  }
  if (!customElements.get('arkhe-theme-toggle')) {
    customElements.define('arkhe-theme-toggle', ArkheThemeToggleElement);
  }
}
