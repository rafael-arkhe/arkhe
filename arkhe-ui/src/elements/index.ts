/**
 * Custom Elements agnósticos de framework do @arkhe/ui para consumo direto
 * em aplicações Angular 21 (preflight, melodic-lab) ou HTML estático.
 *
 * Consomem apenas as variáveis CSS de `@arkhe/ui/tokens.css`, preservando
 * alternância entre tema escuro/claro e CSP offline estrito.
 */

export type ArkheElementStatus = 'verified' | 'partial' | 'pending' | 'error';

/**
 * Estados epistêmicos `tau` aceitos pelos Custom Elements AGI somente leitura.
 * Qualquer valor ausente assume `HOLD` e valores desconhecidos degradam fail-closed para `INVALID`.
 */
export type ArkheAgiTauState = 'VERIFIED' | 'HOLD' | 'EXPIRED' | 'INVALID';

/**
 * Estado do portão de congelamento exibido pela barra epistêmica AGI somente leitura.
 */
export type ArkheAgiFreezeGateState = 'NOT_AUTHORIZED' | 'FROZEN' | 'AUTHORIZED';

/**
 * Tags dos 2 Custom Elements AGI somente leitura exportados para consumo
 * agnóstico de framework (ex.: Angular 21 com Signals).
 * Modais de controle mutáveis (`dispatch`, `containment`, `promotion`) permanecem exclusivos do React 19.
 */
export const ARKHE_AGI_READONLY_ELEMENT_TAGS = Object.freeze([
  'arkhe-agi-top-bar',
  'arkhe-agi-evidence-inspector',
] as const);

export type ArkheAgiReadonlyElementTag = (typeof ARKHE_AGI_READONLY_ELEMENT_TAGS)[number];

/**
 * Contrato de atributos HTML do Custom Element `<arkhe-agi-top-bar>` (somente leitura).
 */
export interface ArkheAgiTopBarAttributes {
  readonly tau?: ArkheAgiTauState;
  readonly 'freeze-gate'?: ArkheAgiFreezeGateState;
  readonly 'runtime-status'?: string;
  readonly 'authority-boundary'?: string;
  readonly 'spec-version'?: string;
  readonly label?: string;
}

/**
 * Contrato de atributos HTML do Custom Element `<arkhe-agi-evidence-inspector>` (somente leitura).
 */
export interface ArkheAgiEvidenceInspectorAttributes {
  readonly 'evidence-id'?: string;
  readonly title?: string;
  readonly kind?: string;
  readonly tau?: ArkheAgiTauState;
  readonly digest?: string;
  readonly 'jcs-sha256'?: string;
  readonly 'signature-suite'?: string;
  readonly 'receipt-json'?: string;
}

/**
 * Payload do evento `arkhe-evidence-copy` disparado na cópia somente leitura do recibo RFC 8785 JCS.
 */
export interface ArkheAgiEvidenceCopyDetail {
  readonly evidenceId: string;
  readonly jcsSha256: string;
  readonly receiptJson: string;
  readonly copied: boolean;
}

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
    const doc = this.ownerDocument ?? (typeof document !== 'undefined' ? document : null);
    if (!doc) return;
    const root = this.shadowRoot ?? this.attachShadow({ mode: 'open' });
    const styleEl = doc.createElement('style');
    styleEl.textContent = `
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
    `;
    const slotEl = doc.createElement('slot');
    root.replaceChildren(styleEl, slotEl);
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
    const doc = this.ownerDocument ?? (typeof document !== 'undefined' ? document : null);
    if (!doc) return;
    const root = this.shadowRoot ?? this.attachShadow({ mode: 'open' });
    const styleEl = doc.createElement('style');
    styleEl.textContent = `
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
    `;
    const headerEl = doc.createElement('header');
    headerEl.className = 'bar';
    const brandEl = doc.createElement('div');
    brandEl.className = 'brand';
    const titleEl = doc.createElement('span');
    titleEl.className = 'title';
    titleEl.textContent = title;
    const subtitleEl = doc.createElement('span');
    subtitleEl.className = 'subtitle';
    subtitleEl.textContent = subtitle;
    brandEl.append(titleEl, subtitleEl);
    const actionsEl = doc.createElement('div');
    actionsEl.className = 'actions';
    actionsEl.append(doc.createElement('slot'));
    headerEl.append(brandEl, actionsEl);
    root.replaceChildren(styleEl, headerEl);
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
    const doc = this.ownerDocument ?? (typeof document !== 'undefined' ? document : null);
    if (!doc) return null;
    const root = this.shadowRoot ?? this.attachShadow({ mode: 'open' });
    let btn = root.querySelector('button');
    if (!btn) {
      const styleEl = doc.createElement('style');
      styleEl.textContent = `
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
    `;
      btn = doc.createElement('button');
      btn.type = 'button';
      btn.textContent = 'Tema claro';
      root.replaceChildren(styleEl, btn);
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

/**
 * `<arkhe-usf-authority-banner>` — exibe os invariantes normativos fail-closed do
 * **USF P7 · Unified Studio** (`Sem autoridade de segurança`, `USF-FND-003` e
 * `Freeze Gate: NOT_AUTHORIZED`) para consumo agnóstico de framework.
 */
export class ArkheUsfAuthorityBannerElement extends BaseHTMLElement {
  static get observedAttributes(): string[] {
    return ['project-id', 'spec-version'];
  }

  connectedCallback(): void {
    this.render();
  }

  attributeChangedCallback(): void {
    this.render();
  }

  private render(): void {
    const projectId = this.getAttribute('project-id') ?? 'proj-alpha-kernel';
    const specVersion = this.getAttribute('spec-version') ?? 'USF-P7 Unified Studio v0.2-draft';
    const doc = this.ownerDocument ?? (typeof document !== 'undefined' ? document : null);
    if (!doc) return;
    const root = this.shadowRoot ?? this.attachShadow({ mode: 'open' });
    const styleEl = doc.createElement('style');
    styleEl.textContent = `
      :host {
        display: block;
        background-color: var(--panel, #18181b);
        color: var(--text-primary, #fafafa);
        border: 1px solid var(--border-strong, rgba(255, 255, 255, 0.12));
        border-radius: var(--radius-control, 0.375rem);
        font-family: var(--font-sans, system-ui, sans-serif);
        padding: 0.5rem 0.75rem;
      }
      .banner {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 0.5rem;
      }
      .pills {
        display: inline-flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 0.5rem;
      }
      .pill {
        display: inline-flex;
        align-items: center;
        border-radius: 9999px;
        padding: 0.125rem 0.5rem;
        font-size: 0.75rem;
        font-weight: 600;
        border: 1px solid transparent;
      }
      .pill--error {
        background-color: var(--status-error-bg, #2c1419);
        color: var(--status-error-fg, #fb7185);
        border-color: var(--status-error-border, #2c1419);
      }
      .pill--brand {
        background-color: var(--status-verified-bg, #0d2b28);
        color: var(--status-verified-fg, #2dd4bf);
        border-color: var(--status-verified-border, #0d2b28);
      }
      .pill--pending {
        background-color: var(--status-pending-bg, #232327);
        color: var(--status-pending-fg, #d4d4d8);
        border-color: var(--status-pending-border, #232327);
      }
      .meta {
        font-size: 0.75rem;
        color: var(--text-secondary, #a1a1aa);
      }
    `;
    const container = doc.createElement('section');
    container.className = 'banner';
    container.setAttribute('aria-label', 'Invariantes normativos USF P7');

    const pills = doc.createElement('div');
    pills.className = 'pills';

    const secPill = doc.createElement('span');
    secPill.className = 'pill pill--error';
    secPill.textContent = 'Sem autoridade de segurança';

    const polPill = doc.createElement('span');
    polPill.className = 'pill pill--brand';
    polPill.textContent = 'Autoridade de política: USF-FND-003';

    const freezePill = doc.createElement('span');
    freezePill.className = 'pill pill--pending';
    freezePill.textContent = 'Freeze Gate: NOT_AUTHORIZED';

    pills.append(secPill, polPill, freezePill);

    const meta = doc.createElement('span');
    meta.className = 'meta';
    meta.textContent = `Projeto: ${projectId} · Spec: ${specVersion}`;

    container.append(pills, meta);
    root.replaceChildren(styleEl, container);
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
  if (!customElements.get('arkhe-usf-authority-banner')) {
    customElements.define('arkhe-usf-authority-banner', ArkheUsfAuthorityBannerElement);
  }
}
