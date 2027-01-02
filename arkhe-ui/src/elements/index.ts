/**
 * Custom Elements agnósticos de framework do @arkhe/ui para consumo direto
 * em aplicações Angular 21 (preflight, melodic-lab) ou HTML estático.
 *
 * Consomem apenas as variáveis CSS de `@arkhe/ui/tokens.css`, preservando
 * alternância entre tema escuro/claro e CSP offline estrito.
 */

export type ArkheElementStatus = 'verified' | 'partial' | 'pending' | 'error';

/**
 * Estados epistêmicos fail-closed (`tau`) para a barra superior, inspetor e modais AGI.
 * Valores ausentes assumem `HOLD` e valores desconhecidos degradam fail-closed para `INVALID`.
 * Somente `VERIFIED` libera ações de autoridade quando todas as demais
 * pré-condições normativas também forem atendidas.
 */
export type ArkheAgiTauState = 'VERIFIED' | 'HOLD' | 'EXPIRED' | 'MISSING' | 'INVALID';

/**
 * Estado normativo do Freeze Gate (`USF-FND-003`).
 */
export type ArkheAgiFreezeGateStatus = 'NOT_AUTHORIZED' | 'AUTHORIZED';

/**
 * Estado estendido do portão de congelamento exibido pela barra epistêmica AGI somente leitura.
 */
export type ArkheAgiFreezeGateState = 'NOT_AUTHORIZED' | 'FROZEN' | 'AUTHORIZED';

/**
 * Estado de saúde do runtime local BitLLM (`127.0.0.1:7778`).
 */
export type ArkheAgiBitllmHealth = 'ONLINE' | 'DEGRADED' | 'OFFLINE' | 'UNKNOWN';

/**
 * Estado de verificação pós-quântica (`Ed25519 + ML-DSA-65`) no inspetor de evidências.
 */
export type ArkheAgiPqcStatus = 'VERIFIED' | 'HOLD' | 'INVALID' | 'UNVERIFIED';

/**
 * Modais fail-closed AGI suportados por `<arkhe-agi-fail-closed-modal>`.
 */
export type ArkheAgiModalKind =
  'agi-dispatch-action' | 'agi-containment-control' | 'agi-model-promotion';

export type ArkheAgiContainmentAction =
  'InterruptAuthority' | 'ContainmentGate' | 'AuthorityToken' | 'RollbackManager';

export type ArkheAgiModelRegistryOp = 'pin' | 'promote' | 'resolve';

export type ArkheAgiExpressivityClass = 'TC0' | 'NC1' | 'Hybrid';

export type ArkheAgiActionGateId = 'G0' | 'G1' | 'G2' | 'G3' | 'G4' | 'G5';

/**
 * Tags dos 2 Custom Elements AGI somente leitura exportados para consumo
 * agnóstico de framework (ex.: Angular 21 com Signals).
 */
export const ARKHE_AGI_READONLY_ELEMENT_TAGS = Object.freeze([
  'arkhe-agi-top-bar',
  'arkhe-agi-evidence-inspector',
] as const);

export type ArkheAgiReadonlyElementTag = (typeof ARKHE_AGI_READONLY_ELEMENT_TAGS)[number];

export interface ArkheAgiTopBarAttributes {
  readonly tau?: ArkheAgiTauState | string;
  readonly 'freeze-gate'?: ArkheAgiFreezeGateStatus | ArkheAgiFreezeGateState | string;
  readonly 'bitllm-health'?: ArkheAgiBitllmHealth | string;
  readonly 'runtime-status'?: string;
  readonly 'authority-boundary'?: string;
  readonly 'spec-version'?: string;
  readonly label?: string;
}

export interface ArkheAgiEvidenceInspectorAttributes {
  readonly 'payload-json'?: string;
  readonly 'receipt-json'?: string;
  readonly 'jcs-sha256'?: string;
  readonly 'pqc-status'?: ArkheAgiPqcStatus | string;
  readonly 'evidence-id'?: string;
  readonly title?: string;
  readonly kind?: string;
  readonly tau?: ArkheAgiTauState | string;
  readonly digest?: string;
  readonly 'signature-suite'?: string;
}

export interface ArkheAgiFailClosedModalAttributes {
  'modal-kind'?: ArkheAgiModalKind | string;
  open?: string | boolean;
  tau?: ArkheAgiTauState | string;
  'freeze-gate'?: ArkheAgiFreezeGateStatus | string;
  'action-scope'?: string;
  'consent-scope'?: string;
  'budget-cost'?: string;
  'budget-remaining'?: string;
  'pii-detected'?: string;
  'safety-veto'?: string;
  'gates-passed'?: string;
  'target-id'?: string;
  'containment-action'?: ArkheAgiContainmentAction | string;
  reason?: string;
  'explicit-confirmation'?: string;
  'model-id'?: string;
  'registry-op'?: ArkheAgiModelRegistryOp | string;
  expressivity?: ArkheAgiExpressivityClass | string;
  'evidence-digest'?: string;
  'pending-gates'?: string;
  'o06-passed'?: string;
  'o06-total'?: string;
  'current-digest'?: string;
  'candidate-digest'?: string;
  'confirm-step'?: '1' | '2' | string;
}

export interface ArkheAgiValidationResult {
  readonly allowed: boolean;
  readonly verdict: 'ALLOWED' | 'BLOCKED_FAIL_CLOSED' | 'VALIDATION_ERROR';
  readonly errors: readonly string[];
  readonly summaryPtBr: string;
}

export interface ArkheAgiSubmitDetail {
  readonly modalKind: ArkheAgiModalKind;
  readonly verdict: 'ALLOWED';
  readonly summaryPtBr: string;
  readonly payload: Readonly<Record<string, unknown>>;
}

export interface ArkheAgiCloseDetail {
  readonly modalKind: ArkheAgiModalKind;
  readonly reason: 'button' | 'escape';
}

export interface ArkheAgiCopyDetail {
  readonly jcsSha256: string;
  readonly copied: boolean;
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

export interface ArkheAgiTopBarElementContract extends HTMLElement {
  readonly tauState: ArkheAgiTauState;
  readonly freezeGateStatus: ArkheAgiFreezeGateStatus;
  readonly bitllmHealth: ArkheAgiBitllmHealth;
  readonly isAuthorityLocked: boolean;
}

export interface ArkheAgiEvidenceInspectorElementContract extends HTMLElement {
  readonly jcsSha256: string;
  readonly pqcStatus: ArkheAgiPqcStatus;
  readonly hasValidDigest: boolean;
}

export interface ArkheAgiFailClosedModalElementContract extends HTMLElement {
  readonly modalKind: ArkheAgiModalKind;
  evaluatePreconditions(): ArkheAgiValidationResult;
  attemptSubmit(): ArkheAgiValidationResult;
}

export const ARKHE_AGI_ELEMENT_TAGS = Object.freeze([
  'arkhe-agi-top-bar',
  'arkhe-agi-evidence-inspector',
  'arkhe-agi-fail-closed-modal',
] as const);

export type ArkheAgiElementTagName = (typeof ARKHE_AGI_ELEMENT_TAGS)[number];

declare global {
  interface HTMLElementTagNameMap {
    'arkhe-status-badge': ArkheStatusBadgeElement;
    'arkhe-shell-bar': ArkheShellBarElement;
    'arkhe-theme-toggle': ArkheThemeToggleElement;
    'arkhe-usf-authority-banner': ArkheUsfAuthorityBannerElement;
    'arkhe-agi-top-bar': ArkheAgiTopBarElement;
    'arkhe-agi-evidence-inspector': ArkheAgiEvidenceInspectorElement;
    'arkhe-agi-fail-closed-modal': ArkheAgiFailClosedModalElement;
  }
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

const AGI_REQUIRED_GATES: readonly ArkheAgiActionGateId[] = ['G0', 'G1', 'G2', 'G3', 'G4', 'G5'];
const AGI_O06_REQUIRED_TOTAL = 48;
const AGI_VALID_REGISTRY_OPS = new Set<ArkheAgiModelRegistryOp>(['pin', 'promote', 'resolve']);
const AGI_VALID_EXPRESSIVITY = new Set<ArkheAgiExpressivityClass>(['TC0', 'NC1', 'Hybrid']);
const AGI_VALID_CONTAINMENT_ACTIONS = new Set<ArkheAgiContainmentAction>([
  'InterruptAuthority',
  'ContainmentGate',
  'AuthorityToken',
  'RollbackManager',
]);

const SWISS_REDUCED_MOTION_CSS = `
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after {
      transition: none !important;
      animation: none !important;
    }
  }
`;

function normalizeAgiTau(raw: string | null | undefined): ArkheAgiTauState {
  if (raw == null || raw.trim() === '') return 'HOLD';
  const upper = raw.trim().toUpperCase();
  if (
    upper === 'VERIFIED' ||
    upper === 'HOLD' ||
    upper === 'EXPIRED' ||
    upper === 'MISSING' ||
    upper === 'INVALID'
  ) {
    return upper;
  }
  if (upper === 'VERIFICADO') return 'VERIFIED';
  if (upper === 'NAO_DEMONSTRADO' || upper === 'INDETERMINATE') return 'HOLD';
  return 'INVALID';
}

function resolveAgiFreezeGateState(raw: string | null | undefined): ArkheAgiFreezeGateState {
  if (raw == null || raw.trim() === '') return 'NOT_AUTHORIZED';
  const upper = raw.trim().toUpperCase();
  if (upper === 'AUTHORIZED' || upper === 'FROZEN' || upper === 'NOT_AUTHORIZED') {
    return upper;
  }
  return 'NOT_AUTHORIZED';
}

function normalizeFreezeGate(raw: string | null | undefined): ArkheAgiFreezeGateStatus {
  return resolveAgiFreezeGateState(raw) === 'AUTHORIZED' ? 'AUTHORIZED' : 'NOT_AUTHORIZED';
}

function mapAgiTauToCanonicalPtBr(tau: ArkheAgiTauState): string {
  if (tau === 'VERIFIED') return 'CONFIRMADO';
  if (tau === 'HOLD') return 'HIPÓTESE';
  return 'NÃO ENCONTRADO';
}

function normalizeBitllmHealth(raw: string | null | undefined): ArkheAgiBitllmHealth {
  const upper = (raw ?? 'UNKNOWN').trim().toUpperCase();
  if (upper === 'ONLINE' || upper === 'DEGRADED' || upper === 'OFFLINE' || upper === 'UNKNOWN') {
    return upper;
  }
  return 'UNKNOWN';
}

function normalizePqcStatus(raw: string | null | undefined): ArkheAgiPqcStatus {
  const upper = (raw ?? 'UNVERIFIED').trim().toUpperCase();
  if (upper === 'VERIFIED' || upper === 'HOLD' || upper === 'INVALID' || upper === 'UNVERIFIED') {
    return upper;
  }
  return 'UNVERIFIED';
}

function normalizeModalKind(raw: string | null | undefined): ArkheAgiModalKind {
  const val = (raw ?? 'agi-dispatch-action').trim().toLowerCase();
  if (
    val === 'agi-dispatch-action' ||
    val === 'agi-containment-control' ||
    val === 'agi-model-promotion'
  ) {
    return val;
  }
  return 'agi-dispatch-action';
}

function isCanonicalNonPlaceholderSha256(raw: string): boolean {
  const trimmed = raw.trim();
  const match = /^sha256:([0-9a-f]{64})$/i.exec(trimmed);
  if (!match) return false;
  const hex = match[1].toLowerCase();
  if (/^([0-9a-f])\1{63}$/.test(hex)) return false;
  if (hex === '0123456789abcdef'.repeat(4)) return false;
  return true;
}

function parseBoolAttr(raw: string | null | undefined): boolean {
  if (raw == null) return false;
  const normalized = raw.trim().toLowerCase();
  return normalized === 'true' || normalized === '1' || normalized === 'yes';
}

function parseGatesPassed(raw: string | null | undefined): ArkheAgiActionGateId[] {
  if (!raw) return [];
  const seen = new Set<ArkheAgiActionGateId>();
  for (const token of raw.split(',')) {
    const clean = token.trim().toUpperCase();
    if (
      clean === 'G0' ||
      clean === 'G1' ||
      clean === 'G2' ||
      clean === 'G3' ||
      clean === 'G4' ||
      clean === 'G5'
    ) {
      seen.add(clean);
    }
  }
  return Array.from(seen);
}

/**
 * Avalia todas as pré-condições fail-closed de `<arkhe-agi-fail-closed-modal>`.
 * Mantém a fonte única de verdade em `@arkhe/ui/elements` para evitar duplicação
 * em wrappers Angular Signals ou React.
 */
export function validateArkheAgiModalPreconditions(
  kind: ArkheAgiModalKind,
  attrs: ArkheAgiFailClosedModalAttributes,
): ArkheAgiValidationResult {
  const errors: string[] = [];
  const tau = normalizeAgiTau(attrs.tau);
  const freezeGate = normalizeFreezeGate(attrs['freeze-gate']);

  if (kind === 'agi-dispatch-action') {
    const actionScope = (attrs['action-scope'] ?? '').trim();
    const consentScope = (attrs['consent-scope'] ?? '').trim();
    const budgetCost = Number(attrs['budget-cost'] ?? '0');
    const budgetRemaining = Number(attrs['budget-remaining'] ?? '0');
    const piiDetected = parseBoolAttr(attrs['pii-detected']);
    const safetyVeto = parseBoolAttr(attrs['safety-veto']);
    const gatesPassed = parseGatesPassed(attrs['gates-passed']);

    if (tau !== 'VERIFIED') {
      errors.push(`Disciplina tau bloqueada (${tau}): somente VERIFIED libera despacho.`);
    }
    if (freezeGate !== 'AUTHORIZED') {
      errors.push(
        'Bloqueio normativo: Freeze Gate: NOT_AUTHORIZED em USF-FND-003 (Sem autoridade de segurança).',
      );
    }
    if (!actionScope) {
      errors.push('Escopo da ação é obrigatório (ex.: URI usf://agi/...).');
    }
    if (!consentScope) {
      errors.push('consent_scope LGPD é obrigatório antes do despacho.');
    }
    if (!Number.isFinite(budgetCost) || budgetCost <= 0) {
      errors.push('Custo de orçamento no SafetyPlane deve ser maior que zero.');
    }
    if (!Number.isFinite(budgetRemaining) || budgetCost > budgetRemaining) {
      errors.push(
        `Orçamento insuficiente no SafetyPlane (${budgetCost} > ${budgetRemaining} unidades).`,
      );
    }
    if (piiDetected) {
      errors.push('PII detectado pelo guarda LGPD: despacho bloqueado (REJECTED_INDETERMINATE).');
    }
    if (safetyVeto) {
      errors.push('SAFETY_VETO não-sobreponível ativo no SafetyPlane.');
    }
    const missingGates = AGI_REQUIRED_GATES.filter((g) => !gatesPassed.includes(g));
    if (missingGates.length > 0) {
      errors.push(
        `Portões ActionGate pendentes: ${missingGates.join(', ')} (REJECTED_INDETERMINATE).`,
      );
    }

    if (errors.length === 0) {
      return {
        allowed: true,
        verdict: 'ALLOWED',
        errors: [],
        summaryPtBr: `Pré-condições tau, G0–G5, SafetyPlane e LGPD validadas para ${actionScope}.`,
      };
    }

    const normativeBlock =
      tau !== 'VERIFIED' ||
      freezeGate !== 'AUTHORIZED' ||
      piiDetected ||
      safetyVeto ||
      missingGates.length > 0;
    return {
      allowed: false,
      verdict: normativeBlock ? 'BLOCKED_FAIL_CLOSED' : 'VALIDATION_ERROR',
      errors,
      summaryPtBr: `Despacho bloqueado em modo fail-closed (${errors.length} impedimento(s)).`,
    };
  }

  if (kind === 'agi-containment-control') {
    const rawAction = (attrs['containment-action'] ?? 'ContainmentGate').trim();
    const action: ArkheAgiContainmentAction = AGI_VALID_CONTAINMENT_ACTIONS.has(
      rawAction as ArkheAgiContainmentAction,
    )
      ? (rawAction as ArkheAgiContainmentAction)
      : 'ContainmentGate';
    const targetId = (attrs['target-id'] ?? '').trim();
    const reason = (attrs.reason ?? '').trim();
    const explicitConfirmation = parseBoolAttr(attrs['explicit-confirmation']);

    if (!targetId) {
      errors.push('Identificador do alvo de contenção é obrigatório.');
    }
    if (reason.length < 12) {
      errors.push('Motivo auditável obrigatório com pelo menos 12 caracteres.');
    }
    if (!explicitConfirmation) {
      errors.push('Confirmação explícita do operador é obrigatória para acionar contenção.');
    }

    if (errors.length === 0) {
      return {
        allowed: true,
        verdict: 'ALLOWED',
        errors: [],
        summaryPtBr: `Ordem fail-closed ${action} validada para ${targetId} (mediação USF-FND-003).`,
      };
    }
    return {
      allowed: false,
      verdict: 'VALIDATION_ERROR',
      errors,
      summaryPtBr: `Acionamento de ${action} rejeitado por pré-condição ausente (${errors.length}).`,
    };
  }

  // agi-model-promotion
  const modelId = (attrs['model-id'] ?? '').trim();
  const registryOp = (attrs['registry-op'] ?? '').trim() as ArkheAgiModelRegistryOp;
  const expressivity = (attrs.expressivity ?? '').trim() as ArkheAgiExpressivityClass;
  const evidenceDigest = (attrs['evidence-digest'] ?? '').trim();
  const currentDigest = (attrs['current-digest'] ?? '').trim();
  const candidateDigest = (attrs['candidate-digest'] ?? '').trim();
  const pendingGates = Number(attrs['pending-gates'] ?? '1');
  const rawO06Passed = (attrs['o06-passed'] ?? '').trim();
  const rawO06Total = (attrs['o06-total'] ?? '').trim();
  const o06Passed = rawO06Passed !== '' ? Number(rawO06Passed) : Number.NaN;
  const o06Total = rawO06Total !== '' ? Number(rawO06Total) : AGI_O06_REQUIRED_TOTAL;
  const o06Valid =
    Number.isInteger(o06Passed) &&
    Number.isInteger(o06Total) &&
    o06Total === AGI_O06_REQUIRED_TOTAL &&
    o06Passed === AGI_O06_REQUIRED_TOTAL;
  const confirmStep = (attrs['confirm-step'] ?? '1').trim();

  if (tau !== 'VERIFIED') {
    errors.push(`Disciplina tau bloqueada (${tau}): somente VERIFIED libera promoção.`);
  }
  if (freezeGate !== 'AUTHORIZED') {
    errors.push(
      'Promoção bloqueada: Freeze Gate: NOT_AUTHORIZED em USF-FND-003 (Sem autoridade de segurança).',
    );
  }
  if (!modelId) {
    errors.push('Identificador do modelo no ModelRegistry é obrigatório.');
  }
  if (!AGI_VALID_REGISTRY_OPS.has(registryOp)) {
    errors.push('Operação de ModelRegistry inválida (permitido: pin, promote, resolve).');
  }
  if (!AGI_VALID_EXPRESSIVITY.has(expressivity)) {
    errors.push('Classe de expressividade inválida (permitido: TC0, NC1, Hybrid).');
  }
  if (!isCanonicalNonPlaceholderSha256(evidenceDigest)) {
    errors.push(
      'Digest de evidência SHA-256 inválido ou placeholder trivial proibido (formato sha256:<64 hex>).',
    );
  }
  if (!isCanonicalNonPlaceholderSha256(currentDigest)) {
    errors.push(
      'Digest atual (current-digest) SHA-256 inválido ou placeholder proibido (formato sha256:<64 hex>).',
    );
  }
  if (!isCanonicalNonPlaceholderSha256(candidateDigest)) {
    errors.push(
      'Digest candidato (candidate-digest) SHA-256 inválido ou placeholder proibido (formato sha256:<64 hex>).',
    );
  } else if (
    registryOp === 'promote' &&
    isCanonicalNonPlaceholderSha256(currentDigest) &&
    currentDigest.toLowerCase() === candidateDigest.toLowerCase()
  ) {
    errors.push(
      'Para promote, candidate-digest deve diferir de current-digest (diff de hash obrigatório).',
    );
  }
  if (!Number.isFinite(pendingGates) || pendingGates > 0) {
    errors.push(
      `Existem ${Number.isFinite(pendingGates) ? pendingGates : 'indeterminados'} gate(s) normativo(s) pendente(s) no ModelRegistry.`,
    );
  }
  if (!o06Valid) {
    const passedLabel = Number.isFinite(o06Passed) ? String(o06Passed) : 'ausente';
    const totalLabel = Number.isFinite(o06Total) ? String(o06Total) : 'inválido';
    errors.push(
      `Checklist O-06 incompleto (${passedLabel}/${totalLabel}): promoção exige 48/48 (SA-I03).`,
    );
  }
  if (confirmStep !== '2') {
    errors.push(
      'Confirmação em 2 etapas obrigatória (confirm-step="2" após revisão do diff de digest, SA-I01/SA-I03).',
    );
  }

  if (errors.length === 0) {
    return {
      allowed: true,
      verdict: 'ALLOWED',
      errors: [],
      summaryPtBr: `Proposta ${registryOp} validada para ${modelId} (${expressivity}) com O-06 (48/48) e etapa 2 confirmada.`,
    };
  }

  const normativeBlock =
    tau !== 'VERIFIED' ||
    freezeGate !== 'AUTHORIZED' ||
    !Number.isFinite(pendingGates) ||
    pendingGates > 0 ||
    !o06Valid ||
    confirmStep !== '2';
  return {
    allowed: false,
    verdict: normativeBlock ? 'BLOCKED_FAIL_CLOSED' : 'VALIDATION_ERROR',
    errors,
    summaryPtBr: `Operação de ModelRegistry bloqueada em modo fail-closed (${errors.length} impedimento(s)).`,
  };
}

function tauStatusTone(tau: ArkheAgiTauState): ArkheElementStatus {
  if (tau === 'VERIFIED') return 'verified';
  if (tau === 'HOLD') return 'partial';
  if (tau === 'MISSING') return 'pending';
  return 'error';
}

function healthStatusTone(health: ArkheAgiBitllmHealth): ArkheElementStatus {
  if (health === 'ONLINE') return 'verified';
  if (health === 'DEGRADED') return 'partial';
  if (health === 'UNKNOWN') return 'pending';
  return 'error';
}

function pqcStatusTone(pqc: ArkheAgiPqcStatus): ArkheElementStatus {
  if (pqc === 'VERIFIED') return 'verified';
  if (pqc === 'HOLD') return 'partial';
  if (pqc === 'UNVERIFIED') return 'pending';
  return 'error';
}

/**
 * `<arkhe-agi-top-bar tau="HOLD" freeze-gate="NOT_AUTHORIZED" bitllm-health="OFFLINE">`
 * Barra epistêmica superior fail-closed somente leitura (*Swiss Technical Studio*, `@arkhe/tokens`).
 */
export class ArkheAgiTopBarElement
  extends BaseHTMLElement
  implements ArkheAgiTopBarElementContract
{
  static get observedAttributes(): string[] {
    return [
      'tau',
      'freeze-gate',
      'bitllm-health',
      'runtime-status',
      'authority-boundary',
      'spec-version',
      'label',
    ];
  }

  get tauState(): ArkheAgiTauState {
    return normalizeAgiTau(this.getAttribute('tau'));
  }

  get freezeGateStatus(): ArkheAgiFreezeGateStatus {
    return normalizeFreezeGate(this.getAttribute('freeze-gate'));
  }

  get bitllmHealth(): ArkheAgiBitllmHealth {
    return normalizeBitllmHealth(this.getAttribute('bitllm-health'));
  }

  get isAuthorityLocked(): boolean {
    return this.tauState !== 'VERIFIED' || this.freezeGateStatus !== 'AUTHORIZED';
  }

  connectedCallback(): void {
    this.render();
  }

  attributeChangedCallback(): void {
    this.render();
  }

  private render(): void {
    const doc = this.ownerDocument ?? (typeof document !== 'undefined' ? document : null);
    if (!doc) return;
    const root = this.shadowRoot ?? this.attachShadow({ mode: 'open' });

    const tau = this.tauState;
    const freezeGateDisplay = resolveAgiFreezeGateState(this.getAttribute('freeze-gate'));
    const bitllm = this.bitllmHealth;
    const locked = this.isAuthorityLocked;
    const runtimeStatus = this.getAttribute('runtime-status')?.trim() || 'local:offline';
    const authorityBoundary =
      this.getAttribute('authority-boundary')?.trim() || 'Sem autoridade de segurança';
    const specVersion = this.getAttribute('spec-version')?.trim() || 'USF-P7 · AGI Somente Leitura';
    const ariaLabel = this.getAttribute('label')?.trim() || 'Barra epistêmica AGI fail-closed';

    const tauVars = STATUS_VARS[tauStatusTone(tau)];
    const freezeVars = STATUS_VARS[freezeGateDisplay === 'AUTHORIZED' ? 'verified' : 'error'];
    const bitllmVars = STATUS_VARS[healthStatusTone(bitllm)];
    const lockVars = STATUS_VARS[locked ? 'error' : 'verified'];

    const styleEl = doc.createElement('style');
    styleEl.textContent = `
      :host {
        display: block;
        background-color: var(--panel, #18181b);
        color: var(--text-primary, #fafafa);
        border: 1px solid var(--border-strong, #3f3f46);
        border-radius: var(--radius-control, 0.375rem);
        font-family: var(--font-sans, system-ui, sans-serif);
        font-size: 0.8125rem;
      }
      .bar {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 0.5rem;
        padding: 0.5rem 0.75rem;
      }
      .group {
        display: inline-flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 0.5rem;
      }
      .pill {
        display: inline-flex;
        align-items: center;
        gap: 0.25rem;
        border-radius: 9999px;
        border: 1px solid transparent;
        padding: 0.125rem 0.625rem;
        font-family: var(--font-mono, ui-monospace, monospace);
        font-size: 0.8125rem;
        font-weight: 600;
        font-variant-numeric: tabular-nums;
        line-height: 1.35;
      }
      .pill--readonly {
        background-color: var(--status-pending-bg, #232327);
        color: var(--status-pending-fg, #d4d4d8);
        border-color: var(--status-pending-border, #232327);
        font-family: var(--font-sans, system-ui, sans-serif);
      }
      .pill--tau {
        background-color: ${tauVars.bg};
        color: ${tauVars.fg};
        border-color: ${tauVars.border};
      }
      .pill--freeze {
        background-color: ${freezeVars.bg};
        color: ${freezeVars.fg};
        border-color: ${freezeVars.border};
      }
      .pill--bitllm {
        background-color: ${bitllmVars.bg};
        color: ${bitllmVars.fg};
        border-color: ${bitllmVars.border};
      }
      .pill--lock {
        background-color: ${lockVars.bg};
        color: ${lockVars.fg};
        border-color: ${lockVars.border};
      }
      .boundary {
        font-size: 0.8125rem;
        color: var(--text-secondary, #a1a1aa);
      }
      .meta {
        font-family: var(--font-mono, ui-monospace, monospace);
        font-variant-numeric: tabular-nums;
        font-size: 0.75rem;
        color: var(--text-secondary, #a1a1aa);
      }
      ${SWISS_REDUCED_MOTION_CSS}
    `;

    const bar = doc.createElement('section');
    bar.className = 'bar';
    bar.setAttribute('role', 'region');
    bar.setAttribute('aria-label', ariaLabel);
    bar.setAttribute('data-mode', 'readonly');
    bar.setAttribute('data-tau-state', tau);
    bar.setAttribute('data-freeze-gate', freezeGateDisplay);
    bar.setAttribute('data-authority-locked', locked ? 'true' : 'false');

    const group = doc.createElement('div');
    group.className = 'group';

    const readonlyPill = doc.createElement('span');
    readonlyPill.className = 'pill pill--readonly';
    readonlyPill.textContent = 'Somente leitura';

    const tauWrapper = doc.createElement('span');
    tauWrapper.className = 'pill pill--tau';
    tauWrapper.setAttribute('role', 'status');
    tauWrapper.setAttribute('aria-live', 'polite');
    tauWrapper.setAttribute('data-tau-state', tau);

    const tauPill = doc.createElement('span');
    tauPill.setAttribute('data-testid', 'agi-top-bar-tau');
    tauPill.textContent = `tau: ${tau}`;

    const tauCaption = doc.createElement('span');
    tauCaption.textContent = ` (${mapAgiTauToCanonicalPtBr(tau)})`;

    tauWrapper.append(tauPill, tauCaption);

    const freezePill = doc.createElement('span');
    freezePill.className = 'pill pill--freeze';
    freezePill.setAttribute('data-testid', 'agi-top-bar-freeze-gate');
    freezePill.setAttribute('data-freeze-gate', freezeGateDisplay);
    freezePill.textContent = `Freeze Gate: ${freezeGateDisplay}`;

    const bitllmPill = doc.createElement('span');
    bitllmPill.className = 'pill pill--bitllm';
    bitllmPill.setAttribute('data-testid', 'agi-top-bar-bitllm');
    bitllmPill.textContent = `BitLLM: ${bitllm}`;

    const lockPill = doc.createElement('span');
    lockPill.className = 'pill pill--lock';
    lockPill.setAttribute('data-testid', 'agi-top-bar-lock');
    lockPill.textContent = locked ? 'Autoridade bloqueada (fail-closed)' : 'Pré-condição liberada';

    group.append(readonlyPill, tauWrapper, freezePill, bitllmPill, lockPill);

    const boundary = doc.createElement('span');
    boundary.className = 'boundary';
    boundary.textContent = `Simulação ≠ Autoridade · ${authorityBoundary} (USF-FND-003)`;

    const meta = doc.createElement('span');
    meta.className = 'meta';
    meta.textContent = `Runtime: ${runtimeStatus} · ${specVersion}`;

    bar.append(group, boundary, meta);
    root.replaceChildren(styleEl, bar);
  }
}

/**
 * `<arkhe-agi-evidence-inspector payload-json="{...}" jcs-sha256="sha256:..." pqc-status="VERIFIED">`
 * Inspetor somente leitura de evidências RFC 8785 JCS + PQC (`Ed25519 + ML-DSA-65`).
 */
export class ArkheAgiEvidenceInspectorElement
  extends BaseHTMLElement
  implements ArkheAgiEvidenceInspectorElementContract
{
  private copyStatusText = '';
  private copyButton: HTMLButtonElement | null = null;
  private feedbackEl: HTMLDivElement | null = null;

  static get observedAttributes(): string[] {
    return [
      'payload-json',
      'receipt-json',
      'jcs-sha256',
      'pqc-status',
      'evidence-id',
      'title',
      'kind',
      'tau',
      'digest',
      'signature-suite',
    ];
  }

  get jcsSha256(): string {
    return (this.getAttribute('jcs-sha256') ?? '').trim();
  }

  get pqcStatus(): ArkheAgiPqcStatus {
    return normalizePqcStatus(this.getAttribute('pqc-status'));
  }

  get hasValidDigest(): boolean {
    return isCanonicalNonPlaceholderSha256(this.jcsSha256);
  }

  connectedCallback(): void {
    this.render();
  }

  disconnectedCallback(): void {
    this.copyButton?.removeEventListener('click', this.handleCopy);
    this.copyButton = null;
    this.feedbackEl = null;
  }

  attributeChangedCallback(): void {
    this.render();
  }

  private getRawPayload(): string {
    return this.getAttribute('receipt-json') ?? this.getAttribute('payload-json') ?? '';
  }

  private handleCopy = (): void => {
    const evidenceId = this.getAttribute('evidence-id')?.trim() || 'sem-evidencia';
    const jcsSha256Raw = this.jcsSha256;
    const jcsSha256Display = jcsSha256Raw || 'indisponível';
    const rawPayload = this.getRawPayload();
    const receiptJson = rawPayload || '{}';

    const clipboard = typeof navigator !== 'undefined' ? navigator.clipboard : undefined;
    const hasClipboard = Boolean(clipboard && typeof clipboard.writeText === 'function');

    this.copyStatusText = hasClipboard
      ? 'Recibo RFC 8785 JCS copiado para a área de transferência (Recibo JCS).'
      : 'Recibo JCS pronto para cópia local.';
    if (this.feedbackEl) {
      this.feedbackEl.textContent = this.copyStatusText;
    }

    this.dispatchEvent(
      new CustomEvent<ArkheAgiCopyDetail>('arkhe-copy', {
        detail: { jcsSha256: jcsSha256Raw, copied: hasClipboard },
        bubbles: true,
        composed: true,
      }),
    );

    const finalizeEvidenceCopy = (copied: boolean): void => {
      this.copyStatusText = copied
        ? 'Recibo RFC 8785 JCS copiado para a área de transferência (Recibo JCS).'
        : 'Área de transferência indisponível neste contexto (Recibo JCS).';
      if (this.feedbackEl) {
        this.feedbackEl.textContent = this.copyStatusText;
      }
      const detail: ArkheAgiEvidenceCopyDetail = {
        evidenceId,
        jcsSha256: jcsSha256Display,
        receiptJson,
        copied,
      };
      this.dispatchEvent(
        new CustomEvent<ArkheAgiEvidenceCopyDetail>('arkhe-evidence-copy', {
          detail,
          bubbles: true,
          composed: true,
        }),
      );
    };

    if (hasClipboard && clipboard) {
      void Promise.resolve(clipboard.writeText(rawPayload || jcsSha256Raw)).then(
        () => finalizeEvidenceCopy(true),
        () => finalizeEvidenceCopy(false),
      );
      return;
    }
    finalizeEvidenceCopy(false);
  };

  private formatPayload(raw: string): { formatted: string; validJson: boolean } {
    if (!raw.trim()) {
      return { formatted: '{}', validJson: true };
    }
    try {
      const parsed: unknown = JSON.parse(raw);
      return { formatted: JSON.stringify(parsed, null, 2), validJson: true };
    } catch {
      return { formatted: raw, validJson: false };
    }
  }

  private render(): void {
    const doc = this.ownerDocument ?? (typeof document !== 'undefined' ? document : null);
    if (!doc) return;
    const root = this.shadowRoot ?? this.attachShadow({ mode: 'open' });

    this.copyButton?.removeEventListener('click', this.handleCopy);

    const evidenceId = this.getAttribute('evidence-id')?.trim() || 'sem-evidencia';
    const titleText =
      this.getAttribute('title')?.trim() ||
      'Inspetor de Evidência (RFC 8785 JCS · Ed25519 + ML-DSA-65)';
    const kind = this.getAttribute('kind')?.trim() || 'receipt.jcs.v1';
    const tau = normalizeAgiTau(this.getAttribute('tau'));
    const digestAttr = this.getAttribute('digest')?.trim() || 'indisponível';
    const digest = this.jcsSha256;
    const jcsDisplay = digest || 'indisponível';
    const signatureSuite =
      this.getAttribute('signature-suite')?.trim() || 'Ed25519 + ML-DSA-65 / C2PA';
    const validDigest = this.hasValidDigest;
    const pqc = this.pqcStatus;
    const tauVars = STATUS_VARS[tauStatusTone(tau)];
    const pqcVars = STATUS_VARS[pqcStatusTone(pqc)];
    const digestVars = STATUS_VARS[validDigest ? 'verified' : 'error'];
    const { formatted, validJson } = this.formatPayload(this.getRawPayload());

    const styleEl = doc.createElement('style');
    styleEl.textContent = `
      :host {
        display: block;
        background-color: var(--panel, #18181b);
        color: var(--text-primary, #fafafa);
        border: 1px solid var(--border-strong, #3f3f46);
        border-radius: var(--radius-control, 0.375rem);
        font-family: var(--font-sans, system-ui, sans-serif);
        font-size: 0.8125rem;
      }
      .inspector {
        display: flex;
        flex-direction: column;
        gap: 0.75rem;
        padding: 0.75rem 1rem;
      }
      .header {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        justify-content: space-between;
        gap: 0.5rem;
      }
      .title {
        margin: 0;
        font-size: 0.875rem;
        font-weight: 600;
        color: var(--text-primary, #fafafa);
      }
      .meta {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 0.5rem;
      }
      .pill {
        display: inline-flex;
        align-items: center;
        border-radius: 9999px;
        border: 1px solid transparent;
        padding: 0.125rem 0.625rem;
        font-family: var(--font-mono, ui-monospace, monospace);
        font-size: 0.8125rem;
        font-weight: 600;
        font-variant-numeric: tabular-nums;
      }
      .pill--readonly {
        background-color: var(--status-pending-bg, #232327);
        color: var(--status-pending-fg, #d4d4d8);
        border-color: var(--status-pending-border, #232327);
        font-family: var(--font-sans, system-ui, sans-serif);
      }
      .pill--tau {
        background-color: ${tauVars.bg};
        color: ${tauVars.fg};
        border-color: ${tauVars.border};
      }
      .pill--pqc {
        background-color: ${pqcVars.bg};
        color: ${pqcVars.fg};
        border-color: ${pqcVars.border};
      }
      .pill--digest {
        background-color: ${digestVars.bg};
        color: ${digestVars.fg};
        border-color: ${digestVars.border};
        word-break: break-all;
      }
      .meta-list {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(12rem, 1fr));
        gap: 0.5rem 1rem;
        margin: 0;
      }
      .meta-item {
        display: flex;
        flex-direction: column;
        gap: 0.125rem;
      }
      dt {
        font-size: 0.75rem;
        color: var(--text-secondary, #a1a1aa);
      }
      dd {
        margin: 0;
        font-family: var(--font-mono, ui-monospace, monospace);
        font-variant-numeric: tabular-nums;
        font-size: 0.8125rem;
        color: var(--text-primary, #fafafa);
        word-break: break-all;
      }
      .copy-btn {
        min-height: 2rem;
        padding: 0.25rem 0.75rem;
        border-radius: var(--radius-control, 0.375rem);
        border: 1px solid var(--border-control, #71717a);
        background-color: var(--control, #27272a);
        color: var(--text-primary, #fafafa);
        font-family: var(--font-sans, system-ui, sans-serif);
        font-size: 0.8125rem;
        font-weight: 500;
        cursor: pointer;
      }
      .copy-btn:focus-visible {
        outline: 2px solid var(--focus-ring, #22d3ee);
        outline-offset: 2px;
      }
      pre {
        margin: 0;
        padding: 0.75rem;
        background-color: var(--surface, #09090b);
        color: var(--text-primary, #fafafa);
        border: 1px solid var(--border-strong, #3f3f46);
        border-radius: var(--radius-control, 0.375rem);
        font-family: var(--font-mono, ui-monospace, monospace);
        font-size: 0.8125rem;
        font-variant-numeric: tabular-nums;
        overflow-x: auto;
        white-space: pre-wrap;
        word-break: break-word;
      }
      .alert {
        padding: 0.5rem 0.75rem;
        border-radius: var(--radius-control, 0.375rem);
        background-color: ${STATUS_VARS.error.bg};
        color: ${STATUS_VARS.error.fg};
        border: 1px solid ${STATUS_VARS.error.border};
        font-size: 0.8125rem;
      }
      .live {
        min-height: 1.25rem;
        font-size: 0.8125rem;
        color: var(--text-secondary, #a1a1aa);
      }
      ${SWISS_REDUCED_MOTION_CSS}
    `;

    const section = doc.createElement('section');
    section.className = 'inspector';
    section.setAttribute('role', 'region');
    section.setAttribute('aria-label', `${titleText} (${evidenceId})`);
    section.setAttribute('data-mode', 'readonly');
    section.setAttribute('data-tau-state', tau);
    section.setAttribute('data-evidence-id', evidenceId);

    const header = doc.createElement('div');
    header.className = 'header';

    const title = doc.createElement('h3');
    title.className = 'title';
    title.textContent = titleText;

    const copyBtn = doc.createElement('button');
    copyBtn.type = 'button';
    copyBtn.className = 'copy-btn';
    copyBtn.setAttribute('data-testid', 'agi-evidence-copy-btn');
    copyBtn.setAttribute('data-action', 'copy-jcs-receipt');
    copyBtn.textContent = 'Copiar Recibo RFC 8785 JCS';
    copyBtn.addEventListener('click', this.handleCopy);
    this.copyButton = copyBtn;

    header.append(title, copyBtn);

    const meta = doc.createElement('div');
    meta.className = 'meta';

    const readonlyPill = doc.createElement('span');
    readonlyPill.className = 'pill pill--readonly';
    readonlyPill.textContent = 'Somente leitura';

    const tauPill = doc.createElement('span');
    tauPill.className = 'pill pill--tau';
    tauPill.setAttribute('data-tau-state', tau);
    tauPill.textContent = `tau: ${tau} (${mapAgiTauToCanonicalPtBr(tau)})`;

    const pqcPill = doc.createElement('span');
    pqcPill.className = 'pill pill--pqc';
    pqcPill.setAttribute('data-testid', 'agi-evidence-pqc-status');
    pqcPill.textContent = `PQC: ${pqc}`;

    const digestPill = doc.createElement('span');
    digestPill.className = 'pill pill--digest';
    digestPill.setAttribute('data-testid', 'agi-evidence-jcs-sha256');
    digestPill.textContent = validDigest
      ? `JCS SHA-256: ${digest}`
      : `JCS SHA-256 inválido (fail-closed): ${digest || 'ausente'}`;

    meta.append(readonlyPill, tauPill, pqcPill, digestPill);

    const dl = doc.createElement('dl');
    dl.className = 'meta-list';
    const rows: readonly [string, string, string][] = [
      ['ID da Evidência', evidenceId, 'evidence-id'],
      ['Tipo de Evidência', kind, 'evidence-kind'],
      ['Digest', digestAttr, 'evidence-digest'],
      ['SHA-256 RFC 8785 JCS', jcsDisplay, 'evidence-jcs-sha256'],
      ['Suíte Criptográfica', signatureSuite, 'evidence-signature-suite'],
    ];
    for (const [term, value, slot] of rows) {
      const item = doc.createElement('div');
      item.className = 'meta-item';
      const dt = doc.createElement('dt');
      dt.textContent = term;
      const dd = doc.createElement('dd');
      dd.setAttribute('data-field', slot);
      dd.textContent = value;
      item.append(dt, dd);
      dl.append(item);
    }

    section.append(header, meta, dl);

    if (!validDigest || !validJson) {
      const alertEl = doc.createElement('div');
      alertEl.className = 'alert';
      alertEl.setAttribute('role', 'alert');
      alertEl.setAttribute('data-testid', 'agi-evidence-alert');
      alertEl.textContent = !validDigest
        ? 'Digest JCS SHA-256 ausente, malformado ou placeholder trivial: evidência não verificada.'
        : 'Payload JSON malformado: exibido em modo somente leitura fail-closed.';
      section.append(alertEl);
    }

    const pre = doc.createElement('pre');
    pre.setAttribute('data-testid', 'agi-evidence-payload');
    pre.setAttribute('data-field', 'receipt-json');
    pre.textContent = formatted;
    section.append(pre);

    const live = doc.createElement('div');
    live.className = 'live';
    live.setAttribute('role', 'status');
    live.setAttribute('aria-live', 'polite');
    live.setAttribute('data-testid', 'agi-evidence-live');
    live.textContent = !validJson
      ? 'Aviso fail-closed: payload JSON não estruturado exibido em modo bruto somente leitura.'
      : this.copyStatusText;
    this.feedbackEl = live;
    section.append(live);

    root.replaceChildren(styleEl, section);
  }
}

const MODAL_META: Record<ArkheAgiModalKind, { title: string; submitLabel: string }> = {
  'agi-dispatch-action': {
    title: 'Despachar Ação AGI (ActionGate G0–G5 · SafetyPlane)',
    submitLabel: 'Validar e Despachar',
  },
  'agi-containment-control': {
    title: 'Controle de Contenção Fail-Closed (Graduated Response)',
    submitLabel: 'Executar Contenção',
  },
  'agi-model-promotion': {
    title: 'Promoção no ModelRegistry (O-06 48/48 · Freeze Gate)',
    submitLabel: 'Confirmar Promoção (Etapa 2)',
  },
};

/**
 * `<arkhe-agi-fail-closed-modal modal-kind="agi-dispatch-action|agi-containment-control|agi-model-promotion">`
 * Emite `arkhe-submit` exclusivamente quando todas as pré-condições fail-closed passam.
 */
export class ArkheAgiFailClosedModalElement
  extends BaseHTMLElement
  implements ArkheAgiFailClosedModalElementContract
{
  private lastValidation: ArkheAgiValidationResult | null = null;

  static get observedAttributes(): string[] {
    return [
      'modal-kind',
      'open',
      'tau',
      'freeze-gate',
      'action-scope',
      'consent-scope',
      'budget-cost',
      'budget-remaining',
      'pii-detected',
      'safety-veto',
      'gates-passed',
      'target-id',
      'containment-action',
      'reason',
      'explicit-confirmation',
      'model-id',
      'registry-op',
      'expressivity',
      'evidence-digest',
      'pending-gates',
      'o06-passed',
      'o06-total',
      'current-digest',
      'candidate-digest',
      'confirm-step',
    ];
  }

  get modalKind(): ArkheAgiModalKind {
    return normalizeModalKind(this.getAttribute('modal-kind'));
  }

  private readAttributes(): ArkheAgiFailClosedModalAttributes {
    return {
      'modal-kind': this.modalKind,
      open: this.hasAttribute('open') && this.getAttribute('open') !== 'false',
      tau: this.getAttribute('tau') ?? undefined,
      'freeze-gate': this.getAttribute('freeze-gate') ?? undefined,
      'action-scope': this.getAttribute('action-scope') ?? undefined,
      'consent-scope': this.getAttribute('consent-scope') ?? undefined,
      'budget-cost': this.getAttribute('budget-cost') ?? undefined,
      'budget-remaining': this.getAttribute('budget-remaining') ?? undefined,
      'pii-detected': this.getAttribute('pii-detected') ?? undefined,
      'safety-veto': this.getAttribute('safety-veto') ?? undefined,
      'gates-passed': this.getAttribute('gates-passed') ?? undefined,
      'target-id': this.getAttribute('target-id') ?? undefined,
      'containment-action': this.getAttribute('containment-action') ?? undefined,
      reason: this.getAttribute('reason') ?? undefined,
      'explicit-confirmation': this.getAttribute('explicit-confirmation') ?? undefined,
      'model-id': this.getAttribute('model-id') ?? undefined,
      'registry-op': this.getAttribute('registry-op') ?? undefined,
      expressivity: this.getAttribute('expressivity') ?? undefined,
      'evidence-digest': this.getAttribute('evidence-digest') ?? undefined,
      'pending-gates': this.getAttribute('pending-gates') ?? undefined,
      'o06-passed': this.getAttribute('o06-passed') ?? undefined,
      'o06-total': this.getAttribute('o06-total') ?? undefined,
      'current-digest': this.getAttribute('current-digest') ?? undefined,
      'candidate-digest': this.getAttribute('candidate-digest') ?? undefined,
      'confirm-step': this.getAttribute('confirm-step') ?? undefined,
    };
  }

  evaluatePreconditions(): ArkheAgiValidationResult {
    return validateArkheAgiModalPreconditions(this.modalKind, this.readAttributes());
  }

  attemptSubmit(): ArkheAgiValidationResult {
    const attrs = this.readAttributes();
    const result = validateArkheAgiModalPreconditions(this.modalKind, attrs);
    this.lastValidation = result;
    this.render();
    if (result.allowed) {
      this.dispatchEvent(
        new CustomEvent<ArkheAgiSubmitDetail>('arkhe-submit', {
          detail: {
            modalKind: this.modalKind,
            verdict: 'ALLOWED',
            summaryPtBr: result.summaryPtBr,
            payload: Object.freeze({ ...attrs }),
          },
          bubbles: true,
          composed: true,
        }),
      );
    }
    return result;
  }

  private handleClose = (reason: 'button' | 'escape'): void => {
    this.removeAttribute('open');
    this.dispatchEvent(
      new CustomEvent<ArkheAgiCloseDetail>('arkhe-close', {
        detail: { modalKind: this.modalKind, reason },
        bubbles: true,
        composed: true,
      }),
    );
  };

  private handleKeydown = (event: KeyboardEvent): void => {
    if (event.key === 'Escape') {
      event.preventDefault();
      this.handleClose('escape');
    }
  };

  connectedCallback(): void {
    this.render();
  }

  attributeChangedCallback(): void {
    this.lastValidation = null;
    this.render();
  }

  private render(): void {
    const doc = this.ownerDocument ?? (typeof document !== 'undefined' ? document : null);
    if (!doc) return;
    const root = this.shadowRoot ?? this.attachShadow({ mode: 'open' });

    const isOpen = this.hasAttribute('open') && this.getAttribute('open') !== 'false';
    if (!isOpen) {
      root.replaceChildren();
      return;
    }

    const kind = this.modalKind;
    const meta = MODAL_META[kind];
    const attrs = this.readAttributes();
    const preview = this.lastValidation ?? validateArkheAgiModalPreconditions(kind, attrs);
    const toneVars = STATUS_VARS[preview.allowed ? 'verified' : 'error'];

    const styleEl = doc.createElement('style');
    styleEl.textContent = `
      :host {
        display: block;
        font-family: var(--font-sans, system-ui, sans-serif);
        font-size: 0.8125rem;
      }
      .dialog {
        display: flex;
        flex-direction: column;
        gap: 0.75rem;
        padding: 1rem;
        background-color: var(--panel, #18181b);
        color: var(--text-primary, #fafafa);
        border: 1px solid var(--border-strong, #3f3f46);
        border-radius: var(--radius-panel, 0.5rem);
      }
      .header {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 0.5rem;
      }
      .title {
        margin: 0;
        font-size: 0.9375rem;
        font-weight: 600;
        color: var(--text-primary, #fafafa);
      }
      .status-pill {
        display: inline-flex;
        align-items: center;
        align-self: flex-start;
        border-radius: 9999px;
        border: 1px solid ${toneVars.border};
        background-color: ${toneVars.bg};
        color: ${toneVars.fg};
        padding: 0.125rem 0.625rem;
        font-family: var(--font-mono, ui-monospace, monospace);
        font-size: 0.8125rem;
        font-weight: 600;
        font-variant-numeric: tabular-nums;
      }
      .alert {
        margin: 0;
        padding: 0.625rem 0.75rem;
        border-radius: var(--radius-control, 0.375rem);
        background-color: ${STATUS_VARS.error.bg};
        color: ${STATUS_VARS.error.fg};
        border: 1px solid ${STATUS_VARS.error.border};
        font-size: 0.8125rem;
      }
      .alert ul {
        margin: 0.375rem 0 0;
        padding-left: 1.25rem;
      }
      .actions {
        display: flex;
        flex-wrap: wrap;
        justify-content: flex-end;
        gap: 0.5rem;
      }
      button {
        min-height: 2.25rem;
        padding: 0.375rem 0.875rem;
        border-radius: var(--radius-control, 0.375rem);
        border: 1px solid var(--border-control, #71717a);
        background-color: var(--control, #27272a);
        color: var(--text-primary, #fafafa);
        font-family: var(--font-sans, system-ui, sans-serif);
        font-size: 0.8125rem;
        font-weight: 600;
        cursor: pointer;
      }
      button:focus-visible {
        outline: 2px solid var(--focus-ring, #22d3ee);
        outline-offset: 2px;
      }
      .submit-btn--allowed {
        background-color: ${STATUS_VARS.verified.bg};
        color: ${STATUS_VARS.verified.fg};
        border-color: ${STATUS_VARS.verified.border};
      }
      ${SWISS_REDUCED_MOTION_CSS}
    `;

    const dialog = doc.createElement('div');
    dialog.className = 'dialog';
    dialog.setAttribute('role', 'dialog');
    dialog.setAttribute('aria-modal', 'true');
    dialog.setAttribute('aria-labelledby', `agi-modal-title-${kind}`);
    dialog.setAttribute('data-modal-kind', kind);
    dialog.addEventListener('keydown', this.handleKeydown);

    const header = doc.createElement('div');
    header.className = 'header';

    const titleEl = doc.createElement('h3');
    titleEl.id = `agi-modal-title-${kind}`;
    titleEl.className = 'title';
    titleEl.textContent = meta.title;

    const closeBtn = doc.createElement('button');
    closeBtn.type = 'button';
    closeBtn.setAttribute('data-testid', 'agi-modal-close-btn');
    closeBtn.setAttribute('aria-label', `Fechar modal ${meta.title}`);
    closeBtn.textContent = 'Fechar';
    closeBtn.addEventListener('click', () => this.handleClose('button'));

    header.append(titleEl, closeBtn);

    const statusPill = doc.createElement('span');
    statusPill.className = 'status-pill';
    statusPill.setAttribute('data-testid', 'agi-modal-verdict');
    statusPill.textContent = `${preview.verdict} · ${preview.summaryPtBr}`;

    dialog.append(header, statusPill);

    if (this.lastValidation && !this.lastValidation.allowed) {
      const alertBox = doc.createElement('div');
      alertBox.className = 'alert';
      alertBox.setAttribute('role', 'alert');
      alertBox.setAttribute('data-testid', 'agi-modal-alert');
      const alertHeading = doc.createElement('strong');
      alertHeading.textContent = this.lastValidation.summaryPtBr;
      const list = doc.createElement('ul');
      for (const err of this.lastValidation.errors) {
        const li = doc.createElement('li');
        li.textContent = err;
        list.append(li);
      }
      alertBox.append(alertHeading, list);
      dialog.append(alertBox);
    }

    const slot = doc.createElement('slot');
    dialog.append(slot);

    if (kind === 'agi-model-promotion') {
      const promoMeta = doc.createElement('div');
      promoMeta.setAttribute('data-testid', 'agi-modal-promotion-summary');
      const stepLabel = (attrs['confirm-step'] ?? '1').trim() === '2' ? '2/2' : '1/2';
      const o06Label = `${attrs['o06-passed'] ?? '0'}/${attrs['o06-total'] ?? String(AGI_O06_REQUIRED_TOTAL)}`;
      promoMeta.textContent = `O-06: ${o06Label} · Etapa: ${stepLabel} · Atual: ${attrs['current-digest'] ?? 'ausente'} → Candidato: ${attrs['candidate-digest'] ?? 'ausente'}`;
      dialog.append(promoMeta);
    }

    const actions = doc.createElement('div');
    actions.className = 'actions';

    if (kind === 'agi-model-promotion' && (attrs['confirm-step'] ?? '1').trim() !== '2') {
      const stepBtn = doc.createElement('button');
      stepBtn.type = 'button';
      stepBtn.setAttribute('data-testid', 'agi-modal-confirm-step-btn');
      stepBtn.textContent = 'Revisar Diff e Avançar para Etapa 2';
      stepBtn.addEventListener('click', () => {
        const step1Check = validateArkheAgiModalPreconditions('agi-model-promotion', {
          ...this.readAttributes(),
          'confirm-step': '2',
        });
        if (step1Check.allowed) {
          this.setAttribute('confirm-step', '2');
        } else {
          this.lastValidation = step1Check;
          this.render();
        }
      });
      actions.append(stepBtn);
    }

    const submitBtn = doc.createElement('button');
    submitBtn.type = 'button';
    submitBtn.className = preview.allowed ? 'submit-btn--allowed' : '';
    submitBtn.setAttribute('data-testid', 'agi-modal-submit-btn');
    submitBtn.textContent = meta.submitLabel;
    submitBtn.addEventListener('click', () => {
      this.attemptSubmit();
    });

    actions.append(submitBtn);
    dialog.append(actions);

    root.replaceChildren(styleEl, dialog);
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
  if (!customElements.get('arkhe-agi-top-bar')) {
    customElements.define('arkhe-agi-top-bar', ArkheAgiTopBarElement);
  }
  if (!customElements.get('arkhe-agi-evidence-inspector')) {
    customElements.define('arkhe-agi-evidence-inspector', ArkheAgiEvidenceInspectorElement);
  }
  if (!customElements.get('arkhe-agi-fail-closed-modal')) {
    customElements.define('arkhe-agi-fail-closed-modal', ArkheAgiFailClosedModalElement);
  }
}
