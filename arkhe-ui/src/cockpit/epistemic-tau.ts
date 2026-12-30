/**
 * Contratos TypeScript puros de estado epistêmico `τ` da interface `arkhe-ui`
 * (Onda 6 — transparência epistêmica ACAL em `pt-BR` sem antropomorfismo).
 *
 * Princípio fail-closed: na ausência de verificação criptográfica concluída ou
 * sob violação de envelope operacional, o estado nunca promove para `VERIFICADO`.
 */

export const EPISTEMIC_TAU_STATES = Object.freeze([
  'VERIFICADO',
  'HOLD',
  'INDETERMINATE',
  'NAO_DEMONSTRADO',
] as const);

export type EpistemicTauState = (typeof EPISTEMIC_TAU_STATES)[number];

/**
 * Rótulos canônicos `τ` definidos em `governance/ptbr-glossary.v1.json::epistemicClarity.canonicalTauLabels`.
 */
export const CANONICAL_TAU_LABELS = Object.freeze([
  'CONFIRMADO',
  'REPORTADO',
  'DERIVADO',
  'HIPÓTESE',
  'NÃO ENCONTRADO',
] as const);

export type CanonicalTauLabel = (typeof CANONICAL_TAU_LABELS)[number];

/**
 * Ponte semiótica fail-closed entre `EpistemicTauState` e a taxonomia canônica `τ`.
 */
export const EPISTEMIC_STATE_TO_CANONICAL_TAU: Readonly<
  Record<EpistemicTauState, CanonicalTauLabel>
> = Object.freeze({
  VERIFICADO: 'CONFIRMADO',
  HOLD: 'HIPÓTESE',
  INDETERMINATE: 'HIPÓTESE',
  NAO_DEMONSTRADO: 'NÃO ENCONTRADO',
});

/** Rótulos canônicos em `pt-BR` exibidos na interface, alinhados a `canonicalTauLabels` sem antropomorfismo. */
export const EPISTEMIC_TAU_LABELS_PT_BR: Readonly<Record<EpistemicTauState, CanonicalTauLabel>> =
  Object.freeze({
    VERIFICADO: EPISTEMIC_STATE_TO_CANONICAL_TAU.VERIFICADO,
    HOLD: EPISTEMIC_STATE_TO_CANONICAL_TAU.HOLD,
    INDETERMINATE: EPISTEMIC_STATE_TO_CANONICAL_TAU.INDETERMINATE,
    NAO_DEMONSTRADO: EPISTEMIC_STATE_TO_CANONICAL_TAU.NAO_DEMONSTRADO,
  });

export type EpistemicTauBadgeTone = 'verified' | 'warning' | 'pending' | 'error';

export type EpistemicTauPillClass =
  'ovb-pill--verified' | 'ovb-pill--warning' | 'ovb-pill--pending' | 'ovb-pill--error';

export type EpistemicTauLiveRegionProps =
  | {
      readonly role: 'status';
      readonly 'aria-live': 'polite';
      readonly 'aria-atomic': 'true';
    }
  | {
      readonly role: 'alert';
      readonly 'aria-live': 'assertive';
      readonly 'aria-atomic': 'true';
    };

/** Metadados de proveniência do estado epistêmico `τ` derivado de recibos/runtime. */
export interface EpistemicTauProvenance {
  /** Fonte objetiva do dado ou recibo (ex.: `offline-replication`, `trust-root-strip`, `ovb-bundle`). */
  readonly source: string;
  /** Digest ou identificador criptográfico do recibo/manifesto verificado, quando disponível. */
  readonly receiptDigest?: string | null;
  /** Identificador da carga de trabalho ou protocolo vinculado, quando disponível. */
  readonly workloadId?: string | null;
  /** Indica se a verificação criptográfica foi concluída com sucesso. */
  readonly cryptographicallyVerified: boolean;
}

/** Descritor canônico em `pt-BR` e metadados semânticos/WCAG 2.2 para cada estado `τ`. */
export interface EpistemicTauDescriptor {
  readonly state: EpistemicTauState;
  readonly canonicalTau: CanonicalTauLabel;
  readonly labelPtBr: CanonicalTauLabel;
  readonly summaryPtBr: string;
  readonly tone: EpistemicTauBadgeTone;
  readonly pillClass: EpistemicTauPillClass;
  readonly liveRegion: EpistemicTauLiveRegionProps;
  readonly blocksPromotion: boolean;
}

/** Registro completo de estado epistêmico `τ` pronto para consumo pelos componentes da UI. */
export interface EpistemicTauRecord {
  readonly state: EpistemicTauState;
  readonly canonicalTau: CanonicalTauLabel;
  readonly labelPtBr: CanonicalTauLabel;
  readonly justificationPtBr: string;
  readonly provenance: EpistemicTauProvenance;
}

export const EPISTEMIC_TAU_DESCRIPTORS_PT_BR: Readonly<
  Record<EpistemicTauState, EpistemicTauDescriptor>
> = Object.freeze({
  VERIFICADO: Object.freeze({
    state: 'VERIFICADO',
    canonicalTau: EPISTEMIC_STATE_TO_CANONICAL_TAU.VERIFICADO,
    labelPtBr: EPISTEMIC_TAU_LABELS_PT_BR.VERIFICADO,
    summaryPtBr:
      'Evidência criptográfica e integridade verificadas dentro do envelope operacional.',
    tone: 'verified',
    pillClass: 'ovb-pill--verified',
    liveRegion: Object.freeze({
      role: 'status',
      'aria-live': 'polite',
      'aria-atomic': 'true',
    }),
    blocksPromotion: false,
  }),
  HOLD: Object.freeze({
    state: 'HOLD',
    canonicalTau: EPISTEMIC_STATE_TO_CANONICAL_TAU.HOLD,
    labelPtBr: EPISTEMIC_TAU_LABELS_PT_BR.HOLD,
    summaryPtBr:
      'Validação retida em HOLD por violação de envelope operacional ou de política; promoção bloqueada.',
    tone: 'error',
    pillClass: 'ovb-pill--error',
    liveRegion: Object.freeze({
      role: 'alert',
      'aria-live': 'assertive',
      'aria-atomic': 'true',
    }),
    blocksPromotion: true,
  }),
  INDETERMINATE: Object.freeze({
    state: 'INDETERMINATE',
    canonicalTau: EPISTEMIC_STATE_TO_CANONICAL_TAU.INDETERMINATE,
    labelPtBr: EPISTEMIC_TAU_LABELS_PT_BR.INDETERMINATE,
    summaryPtBr:
      'Evidência incompleta ou verificação criptográfica não concluída; não inferir conformidade.',
    tone: 'warning',
    pillClass: 'ovb-pill--warning',
    liveRegion: Object.freeze({
      role: 'status',
      'aria-live': 'polite',
      'aria-atomic': 'true',
    }),
    blocksPromotion: true,
  }),
  NAO_DEMONSTRADO: Object.freeze({
    state: 'NAO_DEMONSTRADO',
    canonicalTau: EPISTEMIC_STATE_TO_CANONICAL_TAU.NAO_DEMONSTRADO,
    labelPtBr: EPISTEMIC_TAU_LABELS_PT_BR.NAO_DEMONSTRADO,
    summaryPtBr:
      'Afirmação não demonstrada ou refutada por divergência de integridade ou assinatura inválida.',
    tone: 'error',
    pillClass: 'ovb-pill--error',
    liveRegion: Object.freeze({
      role: 'alert',
      'aria-live': 'assertive',
      'aria-atomic': 'true',
    }),
    blocksPromotion: true,
  }),
});

const CANONICAL_SHA256_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const PLACEHOLDER_SHA256_HEX_RE = /^([0-9a-f])\1{63}$/;

/**
 * Detecta digests SHA-256 placeholder formados pela repetição de um único dígito
 * hexadecimal nos 64 caracteres (ex.: `sha256:0000...`, `sha256:aaaa...`, `sha256:ffff...`).
 */
export function isPlaceholderSha256Digest(value: unknown): boolean {
  if (typeof value !== 'string') {
    return false;
  }
  const normalized = value.toLowerCase();
  const hex = normalized.startsWith('sha256:') ? normalized.slice(7) : normalized;
  return PLACEHOLDER_SHA256_HEX_RE.test(hex);
}

/**
 * Valida em modo fail-closed que `value` é um digest SHA-256 canônico
 * (`sha256:<64 hex minúsculos>`) e não representa um placeholder repetitivo.
 */
export function isCanonicalNonPlaceholderSha256Digest(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    CANONICAL_SHA256_DIGEST_RE.test(value) &&
    !isPlaceholderSha256Digest(value)
  );
}

export function isEpistemicTauState(value: unknown): value is EpistemicTauState {
  return typeof value === 'string' && (EPISTEMIC_TAU_STATES as readonly string[]).includes(value);
}

export function isCanonicalTauLabel(value: unknown): value is CanonicalTauLabel {
  return typeof value === 'string' && (CANONICAL_TAU_LABELS as readonly string[]).includes(value);
}

/**
 * Mapeia `EpistemicTauState` para o rótulo canônico `τ` (`governance/ptbr-glossary.v1.json`).
 * Princípio fail-closed: valores desconhecidos ou ausentes degradam para `HIPÓTESE`.
 */
export function mapEpistemicStateToCanonicalTau(state: unknown): CanonicalTauLabel {
  return isEpistemicTauState(state) ? EPISTEMIC_STATE_TO_CANONICAL_TAU[state] : 'HIPÓTESE';
}

/**
 * Resolve o descritor canônico em `pt-BR` de forma fail-closed:
 * qualquer valor desconhecido ou ausente degrada para `INDETERMINATE`.
 */
export function resolveEpistemicTauDescriptor(state: unknown): EpistemicTauDescriptor {
  return isEpistemicTauState(state)
    ? EPISTEMIC_TAU_DESCRIPTORS_PT_BR[state]
    : EPISTEMIC_TAU_DESCRIPTORS_PT_BR.INDETERMINATE;
}

/**
 * Constrói um `EpistemicTauRecord` fail-closed.
 * Impede promover para `VERIFICADO` quando `provenance.cryptographicallyVerified !== true`,
 * rebaixando automaticamente para `INDETERMINATE`.
 */
export function createEpistemicTauRecord(params: {
  readonly state: EpistemicTauState;
  readonly justificationPtBr?: string | null;
  readonly provenance: EpistemicTauProvenance;
}): EpistemicTauRecord {
  const effectiveState: EpistemicTauState =
    params.state === 'VERIFICADO' && !params.provenance.cryptographicallyVerified
      ? 'INDETERMINATE'
      : params.state;
  const descriptor = resolveEpistemicTauDescriptor(effectiveState);
  const trimmedJustification = params.justificationPtBr?.trim();

  return {
    state: effectiveState,
    canonicalTau: descriptor.canonicalTau,
    labelPtBr: descriptor.labelPtBr,
    justificationPtBr:
      trimmedJustification && trimmedJustification.length > 0
        ? trimmedJustification
        : descriptor.summaryPtBr,
    provenance: params.provenance,
  };
}

/** Entrada para derivação fail-closed do estado epistêmico `τ` no modo USF P7 · Unified Studio. */
export interface UsfStudioEpistemicInput {
  readonly freezeGateStatus: 'NOT_AUTHORIZED';
  readonly policyAuthorityId: 'USF-FND-003';
  readonly activeView: string;
  readonly quarantinedCount: number;
  readonly reportDigest?: string | null;
}

/**
 * Deriva o registro epistêmico canônico `τ` para o modo USF P7 · Unified Studio.
 *
 * Política estritamente fail-closed: como a UI não possui autoridade de segurança
 * (`Sem autoridade de segurança`) e o Freeze Gate permanece `NOT_AUTHORIZED`, o
 * estado nunca promove para `VERIFICADO` (`CONFIRMADO`), mantendo-se em `HOLD`
 * (`HIPÓTESE`) ou degradando para `INDETERMINATE` sob quarentena ativa.
 */
export function createUsfStudioEpistemicRecord(input: UsfStudioEpistemicInput): EpistemicTauRecord {
  const hasQuarantine = input.quarantinedCount > 0;
  return createEpistemicTauRecord({
    state: hasQuarantine ? 'INDETERMINATE' : 'HOLD',
    justificationPtBr: hasQuarantine
      ? `Freeze Gate ${input.freezeGateStatus} com ${input.quarantinedCount} registro(s) em quarentena sob mediação ${input.policyAuthorityId}.`
      : `Freeze Gate ${input.freezeGateStatus}: visualização local sem autoridade de segurança (${input.policyAuthorityId}).`,
    provenance: {
      source: `usf-p7-studio:${input.activeView}`,
      receiptDigest: input.reportDigest ?? null,
      workloadId: input.policyAuthorityId,
      cryptographicallyVerified: false,
    },
  });
}
