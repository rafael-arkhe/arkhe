/**
 * Contratos puros de craft anti-AI-slop do `@arkhe/ui`.
 *
 * Define durações e curvas de movimento calibradas, hierarquia de elevação sem
 * glows/gradientes ornamentais, política obrigatória de `prefers-reduced-motion`
 * e tipos puros para indicadores de transição e carregamento estruturado.
 */

export type CraftMotionScale = 'instant' | 'fast' | 'base';

export type CraftElevationLevel = 'flat' | 'surface' | 'raised';

export type CraftControlState = 'idle' | 'hover' | 'active' | 'disabled';

export type CraftLoadingMode = 'structured' | 'deterministic';

export interface CraftTransitionDescriptor {
  readonly scale: CraftMotionScale;
  readonly durationMs: number;
  readonly easing: string;
  readonly pressScale: number;
  readonly reducedMotion: boolean;
}

export interface CraftIndicatorGeometry {
  readonly activeIndex: number;
  readonly count: number;
  readonly direction: 'ltr' | 'rtl';
}

export const CRAFT_MOTION_TOKENS = {
  durationInstantMs: 90,
  durationFastMs: 140,
  durationBaseMs: 180,
  easeStandard: 'cubic-bezier(0.2, 0, 0, 1)',
  easeTactile: 'cubic-bezier(0.25, 1, 0.5, 1)',
  pressScale: 0.985,
  cssVars: {
    durationInstant: '--motion-duration-instant',
    durationFast: '--motion-duration-fast',
    durationBase: '--motion-duration-base',
    easeStandard: '--motion-ease-standard',
    easeTactile: '--motion-ease-tactile',
    pressScale: '--motion-press-scale',
  },
} as const;

export const CRAFT_ELEVATION_TOKENS = {
  cssVars: {
    flat: '--elevation-flat',
    surface: '--elevation-surface',
    raised: '--elevation-raised',
  },
} as const;

export const CRAFT_REDUCED_MOTION_POLICY = {
  durationMs: 0,
  pressScale: 1,
  allowInfiniteLoop: false,
  allowShimmer: false,
  allowBounce: false,
} as const;

/**
 * Padrões visuais proibidos nos estilos de superfícies e primitivos do `@arkhe/ui`
 * (ex.: foco roxo hardcoded, pulsação/shimmer/spinner infinitos genéricos).
 */
export const CRAFT_DISALLOWED_PATTERNS = {
  hardcodedPurpleFocusHex: '#7c3aed',
  infinitePulseClass: 'ck-pulse',
  infiniteShimmerKeyframes: '@keyframes shimmer',
  infiniteSpinKeyframes: '@keyframes spin',
  legacyLoadingSpinnerClass: 'arkhe-loading-spinner',
} as const;

// ============================================================================
// Especificação Formal Anti-Slop: SLOP-I1..I32, SLOP-G0..G7 e slop_audit_report.yaml
// ============================================================================

export const SLOP_DIMENSIONS = [
  'tokens',
  'typography',
  'color',
  'layout',
  'motion',
  'a11y',
  'ownership',
  'fragmentation',
] as const;

export type SlopDimension = (typeof SLOP_DIMENSIONS)[number];

export type SlopInvariantId =
  | 'SLOP-I1'
  | 'SLOP-I2'
  | 'SLOP-I3'
  | 'SLOP-I4'
  | 'SLOP-I5'
  | 'SLOP-I6'
  | 'SLOP-I7'
  | 'SLOP-I8'
  | 'SLOP-I9'
  | 'SLOP-I10'
  | 'SLOP-I11'
  | 'SLOP-I12'
  | 'SLOP-I13'
  | 'SLOP-I14'
  | 'SLOP-I15'
  | 'SLOP-I16'
  | 'SLOP-I17'
  | 'SLOP-I18'
  | 'SLOP-I19'
  | 'SLOP-I20'
  | 'SLOP-I21'
  | 'SLOP-I22'
  | 'SLOP-I23'
  | 'SLOP-I24'
  | 'SLOP-I25'
  | 'SLOP-I26'
  | 'SLOP-I27'
  | 'SLOP-I28'
  | 'SLOP-I29'
  | 'SLOP-I30'
  | 'SLOP-I31'
  | 'SLOP-I32';

export type SlopInvariantRejectionCode =
  // D1 — Tokens
  | 'REJECTED_HARDCODED_TOKEN'
  | 'REJECTED_TOKEN_DRIFT'
  | 'REJECTED_TOKEN_BREAKING'
  // D2 — Tipografia
  | 'REJECTED_MICRO_TEXT'
  | 'REJECTED_DIM_TEXT'
  | 'REJECTED_TYPE_SCALE'
  | 'REJECTED_GRADIENT_TEXT'
  // D3 — Cor
  | 'REJECTED_DEFAULT_PALETTE'
  | 'REJECTED_AI_DEFAULT_COLOR'
  | 'REJECTED_CONTRAST'
  | 'REJECTED_DARK_MODE_SLOP'
  // D4 — Layout e forma
  | 'REJECTED_SHAPE_FRAGMENTATION'
  | 'REJECTED_OFF_SCALE_SPACING'
  | 'REJECTED_NESTED_CARDS'
  | 'REJECTED_BOILERPLATE_SKELETON'
  // D5 — Movimento
  | 'REJECTED_UNJUSTIFIED_MOTION'
  | 'REJECTED_MOTION_INCONSISTENT'
  | 'REJECTED_MOTION_NO_REDUCE'
  | 'REJECTED_LAYOUT_ANIMATION'
  // D6 — Acessibilidade
  | 'REJECTED_INTERACTIVE_DIV'
  | 'REJECTED_HEADING_SKIP'
  | 'REJECTED_UNLABELED_INPUT'
  | 'REJECTED_ARIA_STATE'
  // D7 — Propriedade e governança
  | 'REJECTED_UNOWNED_COMPONENT'
  | 'REJECTED_INVENTED_PROP'
  | 'REJECTED_PATTERN_DUPLICATION'
  // D8 — Fragmentação e detecção
  | 'REJECTED_PATTERN_FRAGMENTATION'
  | 'REJECTED_SLOP_SCORE'
  // D9 — Anti-padrões de AI Slop 2026 (substância técnica)
  | 'REJECTED_DECORATIVE_COSPLAY'
  | 'REJECTED_PROSE_BLOAT'
  | 'REJECTED_FACADE_SURFACE'
  | 'REJECTED_UNVERIFIED_CLAIM';

export type SlopGateId =
  'SLOP-G0' | 'SLOP-G1' | 'SLOP-G2' | 'SLOP-G3' | 'SLOP-G4' | 'SLOP-G5' | 'SLOP-G6' | 'SLOP-G7';

export type SlopGateRejectionCode =
  | 'REJECTED_BUILD'
  | 'REJECTED_TOKEN_VIOLATION'
  | 'REJECTED_READABILITY'
  | 'REJECTED_STRUCTURE_SLOP'
  | 'REJECTED_MOTION_VIOLATION'
  | 'REJECTED_A11Y_BLOCKER'
  | 'REJECTED_SLOP_THRESHOLD'
  | 'REJECTED_SUBSTANCE_SLOP';

export type SlopVerdict = 'PASS' | 'FAIL_SLOP' | 'FAIL_A11Y' | 'FAIL_STRUCTURE';

export interface SlopInvariantSpec {
  readonly id: SlopInvariantId;
  readonly dimension: SlopDimension;
  readonly gate: SlopGateId;
  readonly rejectionCode: SlopInvariantRejectionCode;
  readonly weight: number;
  readonly description: string;
}

export interface SlopGateSpec {
  readonly id: SlopGateId;
  readonly rejectionCode: SlopGateRejectionCode;
  readonly invariants: readonly SlopInvariantId[];
  readonly description: string;
}

export type SlopDimensionCounts = Record<SlopDimension, number>;

export interface SlopViolation {
  readonly invariantId: SlopInvariantId;
  readonly gateId: SlopGateId;
  readonly dimension: SlopDimension;
  readonly rejectionCode: SlopInvariantRejectionCode;
  readonly message: string;
  readonly file?: string;
  readonly detail?: string;
}

export interface SlopGateResult {
  readonly gateId: SlopGateId;
  readonly passed: boolean;
  readonly rejectionCode: SlopGateRejectionCode | null;
  readonly violations: readonly SlopViolation[];
}

export type SlopGateStatusMap = Record<SlopGateId, 'PASS' | SlopGateRejectionCode>;

export type SlopGateMode = 'ratchet' | 'strict';

export const SLOP_HARD_GATES = [
  'SLOP-G0',
  'SLOP-G4',
  'SLOP-G5',
  'SLOP-G7',
] as const satisfies readonly SlopGateId[];

export const SLOP_SCORE_GATES = [
  'SLOP-G1',
  'SLOP-G2',
  'SLOP-G3',
  'SLOP-G6',
] as const satisfies readonly SlopGateId[];

export const SLOP_STRICT_TELL_SCORE_THRESHOLD = 25;

export interface SlopBaselineCounters {
  readonly hardcoded: number;
  readonly distinct_uncontracted_hex: number;
  readonly micro_text: number;
  readonly off_scale_spacing: number;
  readonly radius_scales_max: number;
  readonly decorative_cosplay: number;
  readonly prose_bloat: number;
  readonly facade_surfaces: number;
  readonly unverified_claims: number;
}

export interface SlopBaseline {
  readonly commit: string;
  readonly timestamp: string;
  readonly counters: SlopBaselineCounters;
  readonly hard_gates_failed: readonly SlopGateId[];
  readonly score_gates_failed: readonly SlopGateId[];
}

export interface SlopRatchetCounterRegression {
  readonly counter: keyof SlopBaselineCounters;
  readonly baseline: number;
  readonly current: number;
  readonly delta: number;
}

export interface SlopRatchetGateOptions {
  readonly mode?: SlopGateMode;
  readonly baseline?: SlopBaseline;
  readonly strictTellScoreThreshold?: number;
}

export interface SlopRatchetGateResult {
  readonly mode: SlopGateMode;
  readonly passed: boolean;
  readonly baseline: SlopBaseline;
  readonly currentCounters: SlopBaselineCounters;
  readonly counterRegressions: readonly SlopRatchetCounterRegression[];
  readonly hardGatesFailed: readonly SlopGateId[];
  readonly hardGateRegressions: readonly SlopGateId[];
  readonly scoreGatesFailed: readonly SlopGateId[];
  readonly strictTellScoreThreshold: number;
  readonly evaluation: SlopAuditEvaluation;
  readonly reason: string | null;
}

export type EvaluateSlopGateFn = (
  input: SlopAuditInput,
  options?: SlopRatchetGateOptions,
) => SlopRatchetGateResult;

export interface SlopTellScoreFormula {
  readonly weights: Readonly<Record<string, number>>;
  readonly computation: string;
  readonly total: number;
  readonly tell_score: number;
  readonly note: string;
}

export type TellScoreFormula = SlopTellScoreFormula;

export interface SlopAuditReport {
  readonly commit: string;
  readonly design_spec_hash: string;
  readonly tell_score: number;
  readonly tell_score_formula: SlopTellScoreFormula;
  readonly type_scale_ok: boolean;
  readonly type_scale_failure_reason: string | null;
  readonly dimensions: SlopDimensionCounts;
  readonly verdict: SlopVerdict;
  readonly gates: SlopGateStatusMap;
}

export interface SlopAuditEvaluation {
  readonly report: SlopAuditReport;
  readonly gateResults: readonly SlopGateResult[];
  readonly violations: readonly SlopViolation[];
  readonly passed: boolean;
}

export interface SlopYamlValidationResult {
  readonly valid: boolean;
  readonly errors: readonly string[];
  readonly report: SlopAuditReport | null;
}

export interface SlopSourceFile {
  readonly path: string;
  readonly content: string;
}

export interface SlopContrastSample {
  readonly label: string;
  readonly ratio: number;
  readonly isLargeOrUi?: boolean;
  readonly theme: 'dark' | 'light';
}

export interface SlopComponentOwnershipEntry {
  readonly name: string;
  readonly owner: string;
  readonly allowedProps?: readonly string[];
}

export interface SlopComponentUsageSample {
  readonly component: string;
  readonly props?: readonly string[];
  readonly file?: string;
}

export interface SlopProseMetrics {
  readonly readmeLoc: number;
  readonly executableCodeLoc: number;
  readonly testLoc: number;
}

export interface SlopModuleSurfaceAudit {
  readonly path: string;
  readonly hasRealConsumer: boolean;
  readonly hasExecutableTest: boolean;
  readonly isEntryPoint?: boolean;
}

export interface SlopAuditInput {
  readonly commit: string;
  readonly buildOk: boolean;
  readonly tokensCss: string;
  readonly baselineRequiredTokens: readonly string[];
  readonly cssFiles: readonly SlopSourceFile[];
  readonly tsxFiles: readonly SlopSourceFile[];
  readonly docFiles?: readonly SlopSourceFile[];
  readonly proseMetrics?: SlopProseMetrics;
  readonly moduleSurfaceAudits?: readonly SlopModuleSurfaceAudit[];
  readonly typeScalePx: readonly number[];
  readonly contrastSamples: readonly SlopContrastSample[];
  readonly darkModeHasToggle: boolean;
  readonly darkModeSurfaceHex: string;
  readonly darkModeHasNeonGlow?: boolean;
  readonly designMdJustifiesAiColor?: boolean;
  readonly surfaceRadiiBySurface: Readonly<Record<string, readonly string[]>>;
  readonly spacingValuesPx: readonly number[];
  readonly ownershipRegistry: readonly SlopComponentOwnershipEntry[];
  readonly componentUsages: readonly SlopComponentUsageSample[];
  readonly doNotCreateList: readonly string[];
  readonly dependencies: readonly string[];
  readonly tellScoreThreshold?: number;
}

export const SLOP_INVARIANTS: Readonly<Record<SlopInvariantId, SlopInvariantSpec>> = {
  'SLOP-I1': {
    id: 'SLOP-I1',
    dimension: 'tokens',
    gate: 'SLOP-G1',
    rejectionCode: 'REJECTED_HARDCODED_TOKEN',
    weight: 6,
    description:
      'Zero tokens hardcoded (cor/espaçamento/raio/tipografia) em estilos de superfície.',
  },
  'SLOP-I2': {
    id: 'SLOP-I2',
    dimension: 'tokens',
    gate: 'SLOP-G1',
    rejectionCode: 'REJECTED_TOKEN_DRIFT',
    weight: 6,
    description: 'Contrato autoritativo de tokens CSS sem referências indefinidas.',
  },
  'SLOP-I3': {
    id: 'SLOP-I3',
    dimension: 'tokens',
    gate: 'SLOP-G1',
    rejectionCode: 'REJECTED_TOKEN_BREAKING',
    weight: 8,
    description: 'Diff contra baseline de tokens sem remoção ou quebra de contrato.',
  },
  'SLOP-I4': {
    id: 'SLOP-I4',
    dimension: 'typography',
    gate: 'SLOP-G2',
    rejectionCode: 'REJECTED_MICRO_TEXT',
    weight: 6,
    description: 'Piso tipográfico de 13px para texto legível.',
  },
  'SLOP-I5': {
    id: 'SLOP-I5',
    dimension: 'typography',
    gate: 'SLOP-G2',
    rejectionCode: 'REJECTED_DIM_TEXT',
    weight: 6,
    description: 'Anti-dimming: proíbe text-zinc-500 e opacity-40 em corpo de texto.',
  },
  'SLOP-I6': {
    id: 'SLOP-I6',
    dimension: 'typography',
    gate: 'SLOP-G2',
    rejectionCode: 'REJECTED_TYPE_SCALE',
    weight: 4,
    description: 'Escala tipográfica modular entre 4 e 6 degraus.',
  },
  'SLOP-I7': {
    id: 'SLOP-I7',
    dimension: 'typography',
    gate: 'SLOP-G2',
    rejectionCode: 'REJECTED_GRADIENT_TEXT',
    weight: 5,
    description: 'Proibição de gradiente em heading por padrão.',
  },
  'SLOP-I8': {
    id: 'SLOP-I8',
    dimension: 'color',
    gate: 'SLOP-G2',
    rejectionCode: 'REJECTED_DEFAULT_PALETTE',
    weight: 6,
    description: 'Proibição de paleta Tailwind padrão (slate-900, indigo-600) como marca.',
  },
  'SLOP-I9': {
    id: 'SLOP-I9',
    dimension: 'color',
    gate: 'SLOP-G2',
    rejectionCode: 'REJECTED_AI_DEFAULT_COLOR',
    weight: 6,
    description:
      'Proibição de creme/bege ou roxo/violeta como primária sem justificativa em DESIGN.md.',
  },
  'SLOP-I10': {
    id: 'SLOP-I10',
    dimension: 'color',
    gate: 'SLOP-G2',
    rejectionCode: 'REJECTED_CONTRAST',
    weight: 10,
    description: 'Contraste WCAG AA 4.5:1 (texto) e 3:1 (elementos não textuais) em runtime.',
  },
  'SLOP-I11': {
    id: 'SLOP-I11',
    dimension: 'color',
    gate: 'SLOP-G2',
    rejectionCode: 'REJECTED_DARK_MODE_SLOP',
    weight: 6,
    description:
      'Modo escuro sem preto puro com glow ornamental e com alternador e contraste equivalente.',
  },
  'SLOP-I12': {
    id: 'SLOP-I12',
    dimension: 'layout',
    gate: 'SLOP-G3',
    rejectionCode: 'REJECTED_SHAPE_FRAGMENTATION',
    weight: 5,
    description: 'Shape Lock com no máximo 3 escalas de raio por superfície.',
  },
  'SLOP-I13': {
    id: 'SLOP-I13',
    dimension: 'layout',
    gate: 'SLOP-G3',
    rejectionCode: 'REJECTED_OFF_SCALE_SPACING',
    weight: 4,
    description: 'Espaçamento aderente à grade modular de 8pt.',
  },
  'SLOP-I14': {
    id: 'SLOP-I14',
    dimension: 'layout',
    gate: 'SLOP-G3',
    rejectionCode: 'REJECTED_NESTED_CARDS',
    weight: 5,
    description: 'Proibição de cartões aninhados por padrão.',
  },
  'SLOP-I15': {
    id: 'SLOP-I15',
    dimension: 'layout',
    gate: 'SLOP-G3',
    rejectionCode: 'REJECTED_BOILERPLATE_SKELETON',
    weight: 5,
    description: 'Anti-skeleton boilerplate: proíbe spinners/shimmers/pulses genéricos.',
  },
  'SLOP-I16': {
    id: 'SLOP-I16',
    dimension: 'motion',
    gate: 'SLOP-G4',
    rejectionCode: 'REJECTED_UNJUSTIFIED_MOTION',
    weight: 5,
    description: 'Movimento com propósito declarado via política calibrada.',
  },
  'SLOP-I17': {
    id: 'SLOP-I17',
    dimension: 'motion',
    gate: 'SLOP-G4',
    rejectionCode: 'REJECTED_MOTION_INCONSISTENT',
    weight: 6,
    description: 'Proibição de curvas bounce/elastic e transition: all.',
  },
  'SLOP-I18': {
    id: 'SLOP-I18',
    dimension: 'motion',
    gate: 'SLOP-G4',
    rejectionCode: 'REJECTED_MOTION_NO_REDUCE',
    weight: 8,
    description: 'prefers-reduced-motion colapsado para 0ms.',
  },
  'SLOP-I19': {
    id: 'SLOP-I19',
    dimension: 'motion',
    gate: 'SLOP-G4',
    rejectionCode: 'REJECTED_LAYOUT_ANIMATION',
    weight: 6,
    description: 'Animação restrita a transform e opacity (sem reflow de layout).',
  },
  'SLOP-I20': {
    id: 'SLOP-I20',
    dimension: 'a11y',
    gate: 'SLOP-G5',
    rejectionCode: 'REJECTED_INTERACTIVE_DIV',
    weight: 10,
    description: 'P0: controles interativos usam <button> ou <a href>, nunca <div onClick>.',
  },
  'SLOP-I21': {
    id: 'SLOP-I21',
    dimension: 'a11y',
    gate: 'SLOP-G5',
    rejectionCode: 'REJECTED_HEADING_SKIP',
    weight: 6,
    description: 'Hierarquia de títulos sem saltos de nível.',
  },
  'SLOP-I22': {
    id: 'SLOP-I22',
    dimension: 'a11y',
    gate: 'SLOP-G5',
    rejectionCode: 'REJECTED_UNLABELED_INPUT',
    weight: 8,
    description: 'Campos de entrada com <label>/aria-label e aria-describedby quando aplicável.',
  },
  'SLOP-I23': {
    id: 'SLOP-I23',
    dimension: 'a11y',
    gate: 'SLOP-G5',
    rejectionCode: 'REJECTED_ARIA_STATE',
    weight: 7,
    description: 'Estados ARIA dinâmicos coerentes em controles interativos.',
  },
  'SLOP-I24': {
    id: 'SLOP-I24',
    dimension: 'ownership',
    gate: 'SLOP-G6',
    rejectionCode: 'REJECTED_UNOWNED_COMPONENT',
    weight: 5,
    description: 'Registro de propriedade legível por máquina para componentes.',
  },
  'SLOP-I25': {
    id: 'SLOP-I25',
    dimension: 'ownership',
    gate: 'SLOP-G6',
    rejectionCode: 'REJECTED_INVENTED_PROP',
    weight: 5,
    description: 'Proibição de props ou componentes inventados fora do contrato.',
  },
  'SLOP-I26': {
    id: 'SLOP-I26',
    dimension: 'ownership',
    gate: 'SLOP-G6',
    rejectionCode: 'REJECTED_PATTERN_DUPLICATION',
    weight: 5,
    description: 'Respeito estrito à lista explícita de padrões "não criar".',
  },
  'SLOP-I27': {
    id: 'SLOP-I27',
    dimension: 'fragmentation',
    gate: 'SLOP-G6',
    rejectionCode: 'REJECTED_PATTERN_FRAGMENTATION',
    weight: 8,
    description: 'Sem bibliotecas concorrentes de UI no pacote.',
  },
  'SLOP-I28': {
    id: 'SLOP-I28',
    dimension: 'fragmentation',
    gate: 'SLOP-G6',
    rejectionCode: 'REJECTED_SLOP_SCORE',
    weight: 10,
    description: 'Tell Score (0–100) dentro do limiar de CI.',
  },
  'SLOP-I29': {
    id: 'SLOP-I29',
    dimension: 'layout',
    gate: 'SLOP-G7',
    rejectionCode: 'REJECTED_DECORATIVE_COSPLAY',
    weight: 8,
    description:
      'Proibição de cosmética excessiva (partículas/canvas decorativo acima da dobra) e desktop-cosplay macOS sem runtime desktop real.',
  },
  'SLOP-I30': {
    id: 'SLOP-I30',
    dimension: 'ownership',
    gate: 'SLOP-G7',
    rejectionCode: 'REJECTED_PROSE_BLOAT',
    weight: 8,
    description:
      'Prosa/README não pode exceder código fonte executável sem cobertura de testes executáveis correspondente.',
  },
  'SLOP-I31': {
    id: 'SLOP-I31',
    dimension: 'ownership',
    gate: 'SLOP-G7',
    rejectionCode: 'REJECTED_FACADE_SURFACE',
    weight: 8,
    description:
      'Proibição de superfícies de fachada sem consumidor real/testes, listas estáticas infladas de modelos/provedores e scaffolds decorativos.',
  },
  'SLOP-I32': {
    id: 'SLOP-I32',
    dimension: 'fragmentation',
    gate: 'SLOP-G7',
    rejectionCode: 'REJECTED_UNVERIFIED_CLAIM',
    weight: 10,
    description:
      'Proibição de alegações numéricas de retorno/performance/superioridade ou substituição de SO sem artefato reproduzível.',
  },
} as const;

export const SLOP_GATES: Readonly<Record<SlopGateId, SlopGateSpec>> = {
  'SLOP-G0': {
    id: 'SLOP-G0',
    rejectionCode: 'REJECTED_BUILD',
    invariants: [],
    description: 'Build e integridade mínima do contrato de tokens.',
  },
  'SLOP-G1': {
    id: 'SLOP-G1',
    rejectionCode: 'REJECTED_TOKEN_VIOLATION',
    invariants: ['SLOP-I1', 'SLOP-I2', 'SLOP-I3'],
    description: 'Tokens hardcoded, drift ou quebra contra baseline.',
  },
  'SLOP-G2': {
    id: 'SLOP-G2',
    rejectionCode: 'REJECTED_READABILITY',
    invariants: [
      'SLOP-I4',
      'SLOP-I5',
      'SLOP-I6',
      'SLOP-I7',
      'SLOP-I8',
      'SLOP-I9',
      'SLOP-I10',
      'SLOP-I11',
    ],
    description: 'Piso tipográfico, paleta, modo escuro e contraste WCAG AA.',
  },
  'SLOP-G3': {
    id: 'SLOP-G3',
    rejectionCode: 'REJECTED_STRUCTURE_SLOP',
    invariants: ['SLOP-I12', 'SLOP-I13', 'SLOP-I14', 'SLOP-I15'],
    description: 'Estrutura: Shape Lock, grade 8pt, sem cartões aninhados e sem boilerplate.',
  },
  'SLOP-G4': {
    id: 'SLOP-G4',
    rejectionCode: 'REJECTED_MOTION_VIOLATION',
    invariants: ['SLOP-I16', 'SLOP-I17', 'SLOP-I18', 'SLOP-I19'],
    description: 'Movimento justificado, sem bounce/all e reduced-motion em 0ms.',
  },
  'SLOP-G5': {
    id: 'SLOP-G5',
    rejectionCode: 'REJECTED_A11Y_BLOCKER',
    invariants: ['SLOP-I20', 'SLOP-I21', 'SLOP-I22', 'SLOP-I23'],
    description: 'Acessibilidade semântica P0 (botões, títulos, rótulos e estados ARIA).',
  },
  'SLOP-G6': {
    id: 'SLOP-G6',
    rejectionCode: 'REJECTED_SLOP_THRESHOLD',
    invariants: ['SLOP-I24', 'SLOP-I25', 'SLOP-I26', 'SLOP-I27', 'SLOP-I28'],
    description: 'Propriedade, ausência de fragmentação e Tell Score abaixo do limiar.',
  },
  'SLOP-G7': {
    id: 'SLOP-G7',
    rejectionCode: 'REJECTED_SUBSTANCE_SLOP',
    invariants: ['SLOP-I29', 'SLOP-I30', 'SLOP-I31', 'SLOP-I32'],
    description:
      'Substância técnica anti-AI-slop 2026: sem cosplay macOS/partículas, README inflado, fachadas sem consumidor ou alegações não verificadas.',
  },
} as const;

export const SLOP_DESIGN_SPEC_CONTRACT = {
  version: '1.0.0',
  minFontSizePx: 13,
  typeScaleMinSteps: 4,
  typeScaleMaxSteps: 6,
  contrastTextMin: 4.5,
  contrastUiMin: 3.0,
  shapeLockMaxRadii: 3,
  spacingGridPt: 8,
  reducedMotionMs: 0,
  defaultTellScoreThreshold: 15,
  maxDecorativeParticles: 12,
  maxAboveFoldDecorativeCanvases: 1,
  maxProseToCodeRatio: 1.0,
  maxStaticModelProviderItems: 15,
  maxUnbackedAgentCount: 4,
  macOsTrafficLightHexTrios: [
    ['#ff5f56', '#ffbd2e', '#27c93f'],
    ['#ff5f57', '#febc2e', '#28c840'],
  ] as readonly (readonly [string, string, string])[],
  requiredCssTokens: [
    '--type-floor',
    '--space-unit',
    '--shape-lock-max-radii',
    '--radius-sm',
    '--radius-md',
    '--radius-lg',
    '--motion-duration-instant',
    '--motion-duration-fast',
    '--motion-duration-base',
    '--motion-ease-standard',
    '--motion-ease-tactile',
    '--motion-press-scale',
    '--elevation-flat',
    '--elevation-surface',
    '--elevation-raised',
  ],
  forbiddenDefaultPalette: [
    'slate-900',
    'indigo-600',
    'bg-slate-900',
    'text-slate-900',
    'bg-indigo-600',
    'text-indigo-600',
    '#0f172a',
    '#4f46e5',
  ],
  forbiddenAiDefaultColors: [
    '#7c3aed',
    '#8b5cf6',
    '#a855f7',
    '#f5f5dc',
    '#faf6f0',
    '#f5ebe0',
    'bg-purple-',
    'bg-violet-',
    'text-purple-',
    'text-violet-',
  ],
  forbiddenCompetingLibraries: [
    '@mui/material',
    '@chakra-ui/react',
    'antd',
    'bootstrap',
    'react-bootstrap',
    'semantic-ui-react',
    '@mantine/core',
    'daisyui',
    'flowbite',
  ],
  doNotCreatePatterns: [
    'Spinner',
    'ShimmerSkeleton',
    'GlassCard',
    'GradientHeading',
    'ClickableDiv',
    'NeonGlowPanel',
    'PurplePrimaryButton',
    'NestedCard',
  ],
  canonicalComponentOwners: [
    {
      name: 'Button',
      owner: '@arkhe/design-systems',
      allowedProps: [
        'variant',
        'size',
        'disabled',
        'type',
        'className',
        'children',
        'onClick',
        'aria-label',
      ],
    },
    {
      name: 'IconButton',
      owner: '@arkhe/design-systems',
      allowedProps: [
        'variant',
        'size',
        'disabled',
        'aria-label',
        'className',
        'children',
        'onClick',
      ],
    },
    {
      name: 'Badge',
      owner: '@arkhe/design-systems',
      allowedProps: ['status', 'className', 'children'],
    },
    {
      name: 'StatusBadge',
      owner: '@arkhe/design-systems',
      allowedProps: ['status', 'className', 'children'],
    },
    {
      name: 'Card',
      owner: '@arkhe/design-systems',
      allowedProps: ['variant', 'className', 'children'],
    },
    {
      name: 'DigestField',
      owner: '@arkhe/design-systems',
      allowedProps: ['label', 'value', 'valueTestId', 'className'],
    },
    {
      name: 'Input',
      owner: '@arkhe/design-systems',
      allowedProps: [
        'id',
        'placeholder',
        'value',
        'defaultValue',
        'disabled',
        'aria-describedby',
        'aria-invalid',
        'className',
      ],
    },
    {
      name: 'Select',
      owner: '@arkhe/design-systems',
      allowedProps: [
        'id',
        'value',
        'defaultValue',
        'disabled',
        'aria-describedby',
        'className',
        'children',
      ],
    },
    {
      name: 'Textarea',
      owner: '@arkhe/design-systems',
      allowedProps: [
        'id',
        'rows',
        'placeholder',
        'value',
        'defaultValue',
        'disabled',
        'aria-describedby',
        'className',
      ],
    },
    {
      name: 'SegmentedControl',
      owner: '@arkhe/design-systems',
      allowedProps: ['aria-label', 'className', 'children'],
    },
    {
      name: 'Tabs',
      owner: '@arkhe/design-systems',
      allowedProps: ['defaultValue', 'value', 'onValueChange', 'idPrefix', 'className', 'children'],
    },
    {
      name: 'ArkheLoadingSkeleton',
      owner: '@arkhe/design-systems',
      allowedProps: ['cards', 'className'],
    },
    { name: 'LoadingCards', owner: '@arkhe/design-systems', allowedProps: ['count', 'className'] },
    {
      name: 'ThemeToggle',
      owner: '@arkhe/design-systems',
      allowedProps: ['theme', 'onThemeChange', 'className'],
    },
    {
      name: 'ModeToggle',
      owner: '@arkhe/design-systems',
      allowedProps: ['mode', 'onModeChange', 'className'],
    },
    { name: 'TauBadge', owner: '@arkhe/design-systems', allowedProps: ['tau', 'className'] },
  ] as readonly SlopComponentOwnershipEntry[],
} as const;

/**
 * Baseline congelado (`slop_baseline`) do estado legado real de `arkhe-ui/src/`.
 *
 * O modo padrão `ratchet` bloqueia apenas violações *net-new* (`current > baseline`)
 * ou regressões em hard gates (`SLOP-G0`, `SLOP-G4`, `SLOP-G5`), evitando migração
 * massiva de dívida legada de uma só vez.
 */
export const SLOP_BASELINE: SlopBaseline = {
  commit: '9d011879',
  timestamp: '2026-12-22T13:05:00Z',
  counters: {
    hardcoded: 0,
    distinct_uncontracted_hex: 0,
    micro_text: 0,
    off_scale_spacing: 0,
    radius_scales_max: 3,
    decorative_cosplay: 0,
    prose_bloat: 0,
    facade_surfaces: 0,
    unverified_claims: 0,
  },
  hard_gates_failed: [],
  score_gates_failed: [],
} as const;

/**
 * Resolve o descritor determinístico de transição para uma escala de movimento,
 * respeitando estritamente a preferência `prefers-reduced-motion: reduce`.
 */
export function resolveCraftTransition(
  scale: CraftMotionScale,
  reducedMotion: boolean,
): CraftTransitionDescriptor {
  if (reducedMotion) {
    return {
      scale,
      durationMs: CRAFT_REDUCED_MOTION_POLICY.durationMs,
      easing: 'linear',
      pressScale: CRAFT_REDUCED_MOTION_POLICY.pressScale,
      reducedMotion: true,
    };
  }

  const durationMs =
    scale === 'instant'
      ? CRAFT_MOTION_TOKENS.durationInstantMs
      : scale === 'fast'
        ? CRAFT_MOTION_TOKENS.durationFastMs
        : CRAFT_MOTION_TOKENS.durationBaseMs;

  const easing =
    scale === 'fast' ? CRAFT_MOTION_TOKENS.easeTactile : CRAFT_MOTION_TOKENS.easeStandard;

  return {
    scale,
    durationMs,
    easing,
    pressScale: CRAFT_MOTION_TOKENS.pressScale,
    reducedMotion: false,
  };
}

// ============================================================================
// Implementação Determinística e Fail-Closed: SLOP-G0..G6 e slop_audit_report.yaml
// ============================================================================

const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

function rotr32(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function sha256Hex(message: string): string {
  const bytes = new TextEncoder().encode(message);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7].map((v) => v.toString(16).padStart(8, '0')).join('');
}

/**
 * Calcula o hash SHA-256 determinístico da especificação formal anti-slop.
 */
export function computeDesignSpecHash(
  spec: unknown = {
    contract: SLOP_DESIGN_SPEC_CONTRACT,
    invariants: SLOP_INVARIANTS,
    gates: SLOP_GATES,
  },
): string {
  return `sha256:${sha256Hex(JSON.stringify(spec))}`;
}

function stripComments(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
}

function extractDeclaredCssVars(css: string): Set<string> {
  const clean = stripComments(css);
  const vars = new Set<string>();
  for (const match of clean.matchAll(/(--[a-zA-Z0-9_-]+)\s*:/g)) {
    vars.add(match[1]);
  }
  return vars;
}

function extractReferencedCssVars(css: string): string[] {
  const clean = stripComments(css);
  const refs: string[] = [];
  for (const match of clean.matchAll(/var\(\s*(--[a-zA-Z0-9_-]+)/g)) {
    refs.push(match[1]);
  }
  return refs;
}

function makeViolation(
  invariantId: SlopInvariantId,
  message: string,
  file?: string,
  detail?: string,
): SlopViolation {
  const spec = SLOP_INVARIANTS[invariantId];
  return {
    invariantId,
    gateId: spec.gate,
    dimension: spec.dimension,
    rejectionCode: spec.rejectionCode,
    message,
    ...(file !== undefined ? { file } : {}),
    ...(detail !== undefined ? { detail } : {}),
  };
}

function hasOvershootBezier(source: string): boolean {
  for (const match of source.matchAll(
    /cubic-bezier\(\s*([-+]?\d*\.?\d+)\s*,\s*([-+]?\d*\.?\d+)\s*,\s*([-+]?\d*\.?\d+)\s*,\s*([-+]?\d*\.?\d+)\s*\)/gi,
  )) {
    const y1 = Number(match[2]);
    const y2 = Number(match[4]);
    if (y1 < 0 || y1 > 1 || y2 < 0 || y2 > 1) {
      return true;
    }
  }
  return false;
}

function collectSlopI29Violations(files: readonly SlopSourceFile[]): SlopViolation[] {
  const found: SlopViolation[] = [];
  const pseudoOsChromeRe =
    /\b(?:macos-window|mac-window|traffic-lights|desktop-cosplay|fake-os-window|os-desktop-shell|MacOSWindow|TrafficLights)\b/;
  const realDesktopRuntimeRe = /@tauri-apps\/|__TAURI__|\belectron\b/i;
  const particleContextRe = /\b(?:particle|particles|tsparticles|starfield|confetti|sparkle)\b/i;

  for (const file of files) {
    const clean = stripComments(file.content);
    const lower = clean.toLowerCase();

    const hasTrafficLightHexTrio = SLOP_DESIGN_SPEC_CONTRACT.macOsTrafficLightHexTrios.some(
      (trio) => trio.every((hex) => lower.includes(hex)),
    );
    if (hasTrafficLightHexTrio) {
      found.push(
        makeViolation(
          'SLOP-I29',
          'Cosplay de window chrome macOS detectado (trio de cores traffic lights #ff5f56/#ffbd2e/#27c93f).',
          file.path,
          'macos-traffic-lights',
        ),
      );
    }

    const pseudoChromeMatch = clean.match(pseudoOsChromeRe);
    if (pseudoChromeMatch && !realDesktopRuntimeRe.test(clean)) {
      found.push(
        makeViolation(
          'SLOP-I29',
          `Classe/componente de pseudo-OS window chrome sem runtime desktop real: ${pseudoChromeMatch[0]}`,
          file.path,
          pseudoChromeMatch[0],
        ),
      );
    }

    let particleViolationAdded = false;
    for (const match of clean.matchAll(
      /\b(?:particleCount|particlesCount|numParticles|particle_count)\s*[:=]\s*\{?\s*(\d+)/gi,
    )) {
      const count = Number(match[1]);
      if (count > SLOP_DESIGN_SPEC_CONTRACT.maxDecorativeParticles) {
        found.push(
          makeViolation(
            'SLOP-I29',
            `Excesso de partículas decorativas (${count} > ${SLOP_DESIGN_SPEC_CONTRACT.maxDecorativeParticles}).`,
            file.path,
            `particles=${count}`,
          ),
        );
        particleViolationAdded = true;
        break;
      }
    }

    if (!particleViolationAdded && particleContextRe.test(clean)) {
      for (const match of clean.matchAll(
        /(?:Array\.from\(\s*\{\s*length\s*:\s*(\d+)\s*\}|new\s+Array\(\s*(\d+)\s*\))/g,
      )) {
        const count = Number(match[1] ?? match[2]);
        if (count > SLOP_DESIGN_SPEC_CONTRACT.maxDecorativeParticles) {
          found.push(
            makeViolation(
              'SLOP-I29',
              `Excesso de partículas geradas na primeira dobra (${count} > ${SLOP_DESIGN_SPEC_CONTRACT.maxDecorativeParticles}).`,
              file.path,
              `particles=${count}`,
            ),
          );
          break;
        }
      }
    }

    const canvasMatches = clean.match(/<canvas\b/gi);
    if (
      canvasMatches &&
      canvasMatches.length > SLOP_DESIGN_SPEC_CONTRACT.maxAboveFoldDecorativeCanvases &&
      (particleContextRe.test(clean) || /\b(?:blur-3xl|glow|ornamental|hero)\b/i.test(clean))
    ) {
      found.push(
        makeViolation(
          'SLOP-I29',
          `Múltiplos elementos <canvas> decorativos acima da dobra (${canvasMatches.length} > ${SLOP_DESIGN_SPEC_CONTRACT.maxAboveFoldDecorativeCanvases}).`,
          file.path,
          `canvas=${canvasMatches.length}`,
        ),
      );
    }
  }

  return found;
}

function collectSlopI30Violations(proseMetrics?: SlopProseMetrics): SlopViolation[] {
  if (!proseMetrics || proseMetrics.readmeLoc <= 0) {
    return [];
  }
  const { readmeLoc, executableCodeLoc, testLoc } = proseMetrics;
  if (executableCodeLoc <= 0) {
    return [
      makeViolation(
        'SLOP-I30',
        `README inflado (${readmeLoc} LOC) sem código fonte executável correspondente.`,
        'README.md',
        `readme=${readmeLoc},code=0`,
      ),
    ];
  }
  const ratio = readmeLoc / executableCodeLoc;
  if (ratio > SLOP_DESIGN_SPEC_CONTRACT.maxProseToCodeRatio && testLoc < readmeLoc) {
    return [
      makeViolation(
        'SLOP-I30',
        `README (${readmeLoc} LOC) excede código executável (${executableCodeLoc} LOC) sem cobertura de testes correspondente (${testLoc} LOC).`,
        'README.md',
        `readme=${readmeLoc},code=${executableCodeLoc},tests=${testLoc}`,
      ),
    ];
  }
  return [];
}

function collectSlopI31Violations(
  tsxFiles: readonly SlopSourceFile[],
  moduleSurfaceAudits?: readonly SlopModuleSurfaceAudit[],
): SlopViolation[] {
  const found: SlopViolation[] = [];

  if (moduleSurfaceAudits) {
    for (const entry of moduleSurfaceAudits) {
      if (!entry.isEntryPoint && !entry.hasRealConsumer && !entry.hasExecutableTest) {
        found.push(
          makeViolation(
            'SLOP-I31',
            `Superfície de fachada sem consumidor real nem teste executável: ${entry.path}`,
            entry.path,
            'unconsumed-untested-module',
          ),
        );
      }
    }
  }

  const realBackendHandlerRe =
    /\b(?:fetch\s*\(|invoke\s*\(|apiClient|onSelectModel|onSubmit|sendMessage|request\s*\()/;

  for (const file of tsxFiles) {
    const clean = stripComments(file.content);

    // 1. Listas/dropdowns estáticos inflados de modelos/provedores (> 15) sem handler real
    const optionMatches = clean.match(/<option\b/gi);
    const hasModelContext = /\b(?:model|modelo|provider|provedor|llm)\b/i.test(clean);
    const hasNoopChange = /\bonChange=\{\s*\(\s*\)\s*=>\s*\{\s*\}\s*\}/.test(clean);
    if (
      optionMatches &&
      optionMatches.length > SLOP_DESIGN_SPEC_CONTRACT.maxStaticModelProviderItems &&
      hasModelContext &&
      (hasNoopChange || !realBackendHandlerRe.test(clean))
    ) {
      found.push(
        makeViolation(
          'SLOP-I31',
          `Lista estática inflada de modelos/provedores (${optionMatches.length} > ${SLOP_DESIGN_SPEC_CONTRACT.maxStaticModelProviderItems}) sem handler/backend real.`,
          file.path,
          `options=${optionMatches.length}`,
        ),
      );
    }

    for (const match of clean.matchAll(
      /\b(?:MODELS|PROVIDERS|LLM_MODELS|AI_MODELS|SUPPORTED_MODELS)\s*=\s*\[([\s\S]*?)\]/g,
    )) {
      const items = match[1].split(',').filter((part) => part.trim().length > 0);
      if (
        items.length > SLOP_DESIGN_SPEC_CONTRACT.maxStaticModelProviderItems &&
        !realBackendHandlerRe.test(clean)
      ) {
        found.push(
          makeViolation(
            'SLOP-I31',
            `Catálogo estático inflado de modelos/provedores (${items.length} > ${SLOP_DESIGN_SPEC_CONTRACT.maxStaticModelProviderItems}) sem integração real.`,
            file.path,
            `catalog=${items.length}`,
          ),
        );
        break;
      }
    }

    // 2. Scaffold Three.js de jogo sem progressão de fase/estado
    const importsThree =
      /from\s+["'](?:three|@react-three\/fiber)["']/.test(clean) || /\bTHREE\.Scene\b/.test(clean);
    const isGameContext = /\b(?:game|jogo|level|fase|stage|score)\b/i.test(clean);
    const hasProgressionState =
      /\b(?:nextLevel|setLevel|levelIndex|levels\.length|currentLevel|stageIndex|phaseTransition)\b/.test(
        clean,
      );
    if (importsThree && isGameContext && !hasProgressionState) {
      found.push(
        makeViolation(
          'SLOP-I31',
          'Scaffold de jogo Three.js sem estado de progressão de fases/níveis.',
          file.path,
          'threejs-single-scene-scaffold',
        ),
      );
    }

    // 3. Wrapper multi-agente em lista de tarefas sem orquestração real
    const isTodoContext = /\b(?:todo|todos|tarefa|tarefas|taskList|task-list)\b/i.test(clean);
    const hasRealOrchestration =
      /\b(?:executeStep|runPipeline|verifyTransition|toolCall|orchestrate|dispatchTask)\b/.test(
        clean,
      );
    if (isTodoContext && !hasRealOrchestration) {
      const agentsArrayMatch = clean.match(/\bAGENTS\s*=\s*\[([\s\S]*?)\]/);
      const agentsCount = agentsArrayMatch
        ? agentsArrayMatch[1].split(',').filter((part) => part.trim().length > 0).length
        : 0;
      const numericAgentsMatch = clean.match(/\b([5-9]|\d{2,})\s+(?:agents|agentes)\b/i);
      if (
        agentsCount > SLOP_DESIGN_SPEC_CONTRACT.maxUnbackedAgentCount ||
        numericAgentsMatch !== null
      ) {
        found.push(
          makeViolation(
            'SLOP-I31',
            'Scaffold multi-agente acoplado a lista de tarefas sem orquestração/verificação real.',
            file.path,
            `agents=${agentsCount || numericAgentsMatch?.[1] || 'many'}`,
          ),
        );
      }
    }

    // 4. Leitor de artigos científicos PDF-only sem parsing/extração/estado
    const isPaperReaderContext = /\b(?:paper|artigo|arxiv|scholar|cient[íi]fico)\b/i.test(clean);
    const hasPdfUpload = /<input\b[^>]*type=["']file["'][^>]*accept=["'][^"']*\.pdf/i.test(clean);
    const hasPdfAnalysisLogic =
      /\b(?:pdfjs|extractText|parsePdf|citations|summarize|analyzeDocument|fetch\s*\()\b/i.test(
        clean,
      );
    if (isPaperReaderContext && hasPdfUpload && !hasPdfAnalysisLogic) {
      found.push(
        makeViolation(
          'SLOP-I31',
          'Leitor de artigos científicos limitado a upload de PDF sem parsing, extração ou estado de análise.',
          file.path,
          'pdf-only-wrapper',
        ),
      );
    }
  }

  return found;
}

function collectSlopI32Violations(files: readonly SlopSourceFile[]): SlopViolation[] {
  const found: SlopViolation[] = [];
  const evidenceRe =
    /https?:\/\/|sha256:|benchmarks\/|\.json\b|\.csv\b|audit_report|repro|evid[êe]ncia reproduz[íi]vel/i;
  const backtestReturnRe =
    /\b\d{3,}(?:[.,]\d+)?%\s*(?:apy|apr|roi|return|retorno|anualizado|annualized|backtest|yield|profit|lucro)\b|\b(?:backtest|apy|apr|retorno\s+anualizado|annualized\s+return)[^.\n]{0,45}\b\d{3,}(?:[.,]\d+)?%/i;
  const unverifiedSloganRe =
    /\b(?:beats\s+tailwind|supera\s+o\s+tailwind|faster\s+than\s+tailwind|tailwind\s+killer|replaces\s+your\s+os|substitui\s+o\s+sistema\s+operacional|substitui\s+seu\s+so|replaces\s+(?:macos|windows)|os\s+replacement)\b/i;
  const unverifiedSpeedMultiplierRe = /\b\d{2,}x\s+(?:faster|mais\s+r[áa]pido)\b/i;

  for (const file of files) {
    const clean = file.path.endsWith('.md') ? file.content : stripComments(file.content);
    const lines = clean.split(/\r?\n/);

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (!line.trim()) continue;
      const hasEvidence = evidenceRe.test(line);

      const backtestMatch = line.match(backtestReturnRe);
      if (backtestMatch && !hasEvidence) {
        found.push(
          makeViolation(
            'SLOP-I32',
            `Alegação numérica de retorno/backtest sem artefato reproduzível: "${backtestMatch[0]}"`,
            file.path,
            backtestMatch[0],
          ),
        );
      }

      const sloganMatch = line.match(unverifiedSloganRe);
      if (sloganMatch && !hasEvidence) {
        found.push(
          makeViolation(
            'SLOP-I32',
            `Slogan de superioridade ou substituição de SO sem evidência reproduzível: "${sloganMatch[0]}"`,
            file.path,
            sloganMatch[0],
          ),
        );
      }

      const speedMatch = line.match(unverifiedSpeedMultiplierRe);
      if (speedMatch && !hasEvidence) {
        found.push(
          makeViolation(
            'SLOP-I32',
            `Alegação de ganho de performance (${speedMatch[0]}) sem link ou artefato reproduzível de benchmark.`,
            file.path,
            speedMatch[0],
          ),
        );
      }
    }
  }

  return found;
}

/**
 * Avaliador determinístico e fail-closed dos 7 gates (`SLOP-G0`..`SLOP-G6`)
 * e das 28 invariantes (`SLOP-I1`..`SLOP-I28`) da especificação anti-slop.
 */
export function evaluateSlopGates(input: SlopAuditInput): SlopAuditEvaluation {
  const violations: SlopViolation[] = [];
  const g0Failed =
    !input.buildOk ||
    input.commit.trim().length === 0 ||
    input.tokensCss.trim().length === 0 ||
    input.baselineRequiredTokens.length === 0;

  const declaredTokens = extractDeclaredCssVars(input.tokensCss);
  declaredTokens.add('--arkhe-header-height');

  // -------------------------------------------------------------------------
  // D1 — Tokens (SLOP-I1..I3) -> SLOP-G1
  // -------------------------------------------------------------------------
  for (const file of input.cssFiles) {
    const clean = stripComments(file.content);
    const hexMatch = clean.match(/#[0-9a-f]{3,8}\b/i);
    if (hexMatch) {
      violations.push(
        makeViolation(
          'SLOP-I1',
          `Cor hex literal hardcoded detectada em CSS: ${hexMatch[0]}`,
          file.path,
          hexMatch[0],
        ),
      );
    }
    const rgbMatch = clean.match(/\brgba?\(\s*\d+/i);
    if (rgbMatch) {
      violations.push(
        makeViolation(
          'SLOP-I1',
          `Cor rgb/rgba literal hardcoded detectada em CSS: ${rgbMatch[0]}`,
          file.path,
          rgbMatch[0],
        ),
      );
    }

    const localVars = extractDeclaredCssVars(clean);
    for (const ref of extractReferencedCssVars(clean)) {
      if (!declaredTokens.has(ref) && !localVars.has(ref)) {
        violations.push(
          makeViolation(
            'SLOP-I2',
            `Referência a token CSS indefinido (drift de contrato): ${ref}`,
            file.path,
            ref,
          ),
        );
      }
    }
  }

  for (const file of input.tsxFiles) {
    const clean = stripComments(file.content);
    const arbitraryToken = clean.match(
      /\b(?:bg|text|border|p|px|py|m|mx|my|gap|rounded)-\[(?:#[0-9a-f]{3,8}|\d+px)\]/i,
    );
    if (arbitraryToken) {
      violations.push(
        makeViolation(
          'SLOP-I1',
          `Token arbitrário hardcoded detectado em TSX: ${arbitraryToken[0]}`,
          file.path,
          arbitraryToken[0],
        ),
      );
    }
  }

  for (const requiredToken of input.baselineRequiredTokens) {
    if (!declaredTokens.has(requiredToken)) {
      violations.push(
        makeViolation(
          'SLOP-I3',
          `Token obrigatório do baseline ausente ou quebrado: ${requiredToken}`,
          'tokens.css',
          requiredToken,
        ),
      );
    }
  }

  // -------------------------------------------------------------------------
  // D2 – Tipografia (SLOP-I4..I7) → SLOP-G2
  // -------------------------------------------------------------------------
  const typeScaleFailureReasons: string[] = [];

  if (input.typeScalePx.length === 0) {
    typeScaleFailureReasons.push(
      'SLOP-I4 (typeScalePx): escala tipográfica ausente no contrato de tokens',
    );
    violations.push(
      makeViolation('SLOP-I4', 'Escala tipográfica ausente (fail-closed).', undefined, 'empty'),
    );
  } else {
    for (const size of input.typeScalePx) {
      if (!Number.isFinite(size) || size < SLOP_DESIGN_SPEC_CONTRACT.minFontSizePx) {
        typeScaleFailureReasons.push(
          `SLOP-I4 (typeScalePx): tamanho ${size}px abaixo do piso --type-floor (${SLOP_DESIGN_SPEC_CONTRACT.minFontSizePx}px)`,
        );
        violations.push(
          makeViolation(
            'SLOP-I4',
            `Tamanho tipográfico abaixo do piso de ${SLOP_DESIGN_SPEC_CONTRACT.minFontSizePx}px: ${size}px`,
            undefined,
            `${size}px`,
          ),
        );
      }
    }

    const uniqueSorted = [...new Set(input.typeScalePx)].sort((a, b) => a - b);
    if (
      uniqueSorted.length < SLOP_DESIGN_SPEC_CONTRACT.typeScaleMinSteps ||
      uniqueSorted.length > SLOP_DESIGN_SPEC_CONTRACT.typeScaleMaxSteps
    ) {
      typeScaleFailureReasons.push(
        `SLOP-I6 (typeScalePx): ${uniqueSorted.length} degraus fora da faixa modular de 4–6 degraus`,
      );
      violations.push(
        makeViolation(
          'SLOP-I6',
          `Escala tipográfica fora da faixa modular de 4–6 degraus (encontrados: ${uniqueSorted.length}).`,
          undefined,
          String(uniqueSorted.length),
        ),
      );
    }
  }

  const allSourceFiles: readonly SlopSourceFile[] = [...input.cssFiles, ...input.tsxFiles];
  for (const file of allSourceFiles) {
    const clean = stripComments(file.content);

    const microCss = clean.match(/font-size\s*:\s*([0-9]+(?:\.[0-9]+)?)px/i);
    if (microCss && Number(microCss[1]) < SLOP_DESIGN_SPEC_CONTRACT.minFontSizePx) {
      typeScaleFailureReasons.push(
        `SLOP-I4 (${file.path}): ${microCss[0]} abaixo do piso --type-floor (${SLOP_DESIGN_SPEC_CONTRACT.minFontSizePx}px)`,
      );
      violations.push(
        makeViolation(
          'SLOP-I4',
          `Micro-texto abaixo de 13px detectado: ${microCss[0]}`,
          file.path,
          microCss[0],
        ),
      );
    }
    const microTw = clean.match(/\btext-\[([0-9]+)px\]/);
    if (microTw && Number(microTw[1]) < SLOP_DESIGN_SPEC_CONTRACT.minFontSizePx) {
      typeScaleFailureReasons.push(
        `SLOP-I4 (${file.path}): ${microTw[0]} abaixo do piso --type-floor (${SLOP_DESIGN_SPEC_CONTRACT.minFontSizePx}px)`,
      );
      violations.push(
        makeViolation(
          'SLOP-I4',
          `Micro-texto arbitrário abaixo de 13px detectado: ${microTw[0]}`,
          file.path,
          microTw[0],
        ),
      );
    }

    const dimMatch = clean.match(/\b(?:text-zinc-500|opacity-40|opacity-30|opacity-20)\b/);
    if (dimMatch) {
      violations.push(
        makeViolation(
          'SLOP-I5',
          `Dimming proibido em texto/corpo detectado: ${dimMatch[0]}`,
          file.path,
          dimMatch[0],
        ),
      );
    }

    const gradText = clean.match(
      /\bbg-clip-text\b|(?:^|[\s;])(?:-webkit-)?background-clip\s*:\s*text\b/i,
    );
    if (gradText) {
      violations.push(
        makeViolation(
          'SLOP-I7',
          `Gradiente em heading/texto proibido por padrão: ${gradText[0].trim()}`,
          file.path,
          gradText[0].trim(),
        ),
      );
    }

    // D3 — Cor (SLOP-I8..I9) -> SLOP-G2
    const lower = clean.toLowerCase();
    for (const token of SLOP_DESIGN_SPEC_CONTRACT.forbiddenDefaultPalette) {
      if (lower.includes(token.toLowerCase())) {
        violations.push(
          makeViolation(
            'SLOP-I8',
            `Paleta Tailwind padrão proibida como marca detectada: ${token}`,
            file.path,
            token,
          ),
        );
        break;
      }
    }

    if (!input.designMdJustifiesAiColor) {
      for (const aiColor of SLOP_DESIGN_SPEC_CONTRACT.forbiddenAiDefaultColors) {
        if (lower.includes(aiColor.toLowerCase())) {
          violations.push(
            makeViolation(
              'SLOP-I9',
              `Cor padrão de AI slop (roxo/violeta ou creme/bege) sem justificativa em DESIGN.md: ${aiColor}`,
              file.path,
              aiColor,
            ),
          );
          break;
        }
      }
    }
  }

  // D3 — Contraste e Dark Mode (SLOP-I10..I11) -> SLOP-G2
  if (input.contrastSamples.length === 0) {
    violations.push(
      makeViolation('SLOP-I10', 'Nenhuma medição de contraste WCAG AA fornecida (fail-closed).'),
    );
  } else {
    for (const sample of input.contrastSamples) {
      const minRequired = sample.isLargeOrUi
        ? SLOP_DESIGN_SPEC_CONTRACT.contrastUiMin
        : SLOP_DESIGN_SPEC_CONTRACT.contrastTextMin;
      if (!Number.isFinite(sample.ratio) || sample.ratio < minRequired) {
        violations.push(
          makeViolation(
            'SLOP-I10',
            `Contraste insuficiente (${sample.ratio.toFixed(2)}:1 < ${minRequired}:1) em "${sample.label}" (${sample.theme}).`,
            undefined,
            `${sample.label}:${sample.ratio}`,
          ),
        );
      }
    }
  }

  const normalizedDarkBg = input.darkModeSurfaceHex.trim().toLowerCase();
  const hasDarkContrast = input.contrastSamples.some((s) => s.theme === 'dark');
  const hasLightContrast = input.contrastSamples.some((s) => s.theme === 'light');
  if (
    !input.darkModeHasToggle ||
    normalizedDarkBg === '#000000' ||
    normalizedDarkBg === '#000' ||
    input.darkModeHasNeonGlow === true ||
    !hasDarkContrast ||
    !hasLightContrast
  ) {
    violations.push(
      makeViolation(
        'SLOP-I11',
        'Modo escuro viola contrato anti-slop (preto puro/glow ornamental ou ausência de alternador/contraste equivalente).',
        undefined,
        normalizedDarkBg || 'missing',
      ),
    );
  }

  // -------------------------------------------------------------------------
  // D4 — Layout e forma (SLOP-I12..I15) -> SLOP-G3
  // -------------------------------------------------------------------------
  const surfaces = Object.entries(input.surfaceRadiiBySurface);
  if (surfaces.length === 0) {
    violations.push(
      makeViolation('SLOP-I12', 'Mapa de Shape Lock por superfície ausente (fail-closed).'),
    );
  } else {
    for (const [surface, radii] of surfaces) {
      const distinct = new Set(radii.map((r) => r.trim()).filter(Boolean));
      if (distinct.size === 0 || distinct.size > SLOP_DESIGN_SPEC_CONTRACT.shapeLockMaxRadii) {
        violations.push(
          makeViolation(
            'SLOP-I12',
            `Shape Lock violado em "${surface}": ${distinct.size} escalas de raio (máximo ${SLOP_DESIGN_SPEC_CONTRACT.shapeLockMaxRadii}).`,
            surface,
            String(distinct.size),
          ),
        );
      }
    }
  }

  if (input.spacingValuesPx.length === 0) {
    violations.push(
      makeViolation('SLOP-I13', 'Valores de espaçamento 8pt ausentes (fail-closed).'),
    );
  } else {
    for (const spacing of input.spacingValuesPx) {
      if (
        !Number.isFinite(spacing) ||
        spacing < 0 ||
        spacing % SLOP_DESIGN_SPEC_CONTRACT.spacingGridPt !== 0
      ) {
        violations.push(
          makeViolation(
            'SLOP-I13',
            `Espaçamento fora da grade de 8pt detectado: ${spacing}px`,
            undefined,
            `${spacing}px`,
          ),
        );
      }
    }
  }

  for (const file of input.tsxFiles) {
    const clean = stripComments(file.content);
    if (/<Card\b[^>]*>[\s\S]*?<Card\b/.test(clean)) {
      violations.push(
        makeViolation(
          'SLOP-I14',
          'Cartões aninhados (<Card> dentro de <Card>) proibidos por padrão.',
          file.path,
          '<Card><Card>',
        ),
      );
    }
    const boilerplateTsx = clean.match(
      /\b(?:animate-pulse|animate-bounce|animate-spin|arkhe-loading-spinner)\b/,
    );
    if (boilerplateTsx) {
      violations.push(
        makeViolation(
          'SLOP-I15',
          `Skeleton/spinner boilerplate proibido detectado: ${boilerplateTsx[0]}`,
          file.path,
          boilerplateTsx[0],
        ),
      );
    }
  }

  for (const file of input.cssFiles) {
    const clean = stripComments(file.content);
    if (/\.card\s*(?:>\s*)?\.card\b/.test(clean)) {
      violations.push(
        makeViolation(
          'SLOP-I14',
          'Seletor de cartões aninhados (.card .card) proibido por padrão.',
          file.path,
          '.card .card',
        ),
      );
    }
    const boilerplateCss = clean.match(
      /@keyframes\s+(?:shimmer|spin)\b|\.(?:spinner|arkhe-loading-spinner)\b/,
    );
    if (boilerplateCss) {
      violations.push(
        makeViolation(
          'SLOP-I15',
          `Skeleton/spinner boilerplate proibido detectado em CSS: ${boilerplateCss[0]}`,
          file.path,
          boilerplateCss[0],
        ),
      );
    }
  }

  // -------------------------------------------------------------------------
  // D5 — Movimento (SLOP-I16..I19) -> SLOP-G4
  // -------------------------------------------------------------------------
  for (const file of allSourceFiles) {
    const clean = stripComments(file.content);
    if (/\bck-pulse\b|\banimation(?:-iteration-count)?\s*:[^;]*\binfinite\b/i.test(clean)) {
      violations.push(
        makeViolation(
          'SLOP-I16',
          'Animação contínua sem propósito declarado detectada.',
          file.path,
          'infinite',
        ),
      );
    }
    if (
      /\btransition-all\b|\btransition\s*:\s*all\b|\b(?:bounce|elastic)\b/i.test(clean) ||
      hasOvershootBezier(clean)
    ) {
      violations.push(
        makeViolation(
          'SLOP-I17',
          'Movimento inconsistente detectado (transition: all, bounce/elastic ou overshoot).',
          file.path,
        ),
      );
    }
  }

  for (const file of input.tsxFiles) {
    const clean = stripComments(file.content);
    if (/\barkhe-tactile\b/.test(clean) && !/data-motion-policy/.test(clean)) {
      violations.push(
        makeViolation(
          'SLOP-I16',
          'Componente com classe de movimento tátil sem declaração de data-motion-policy.',
          file.path,
          'missing data-motion-policy',
        ),
      );
    }
  }

  const reducedMotionSources = [input.tokensCss, ...input.cssFiles.map((f) => f.content)].join(
    '\n',
  );
  const hasReducedMedia = /@media\s*\(\s*prefers-reduced-motion\s*:\s*reduce\s*\)/.test(
    reducedMotionSources,
  );
  const hasZeroMsReduce =
    /--motion-duration-instant\s*:\s*0ms\b/.test(input.tokensCss) &&
    /--motion-duration-fast\s*:\s*0ms\b/.test(input.tokensCss) &&
    /--motion-duration-base\s*:\s*0ms\b/.test(input.tokensCss);
  if (!hasReducedMedia || !hasZeroMsReduce) {
    violations.push(
      makeViolation(
        'SLOP-I18',
        'prefers-reduced-motion: reduce deve colapsar durações de movimento para 0ms.',
        'tokens.css',
        '0ms',
      ),
    );
  }

  for (const file of input.cssFiles) {
    const clean = stripComments(file.content);
    const layoutTransition = clean.match(
      /\btransition(?:-property)?\s*:[^;]*\b(?:width|height|top|left|right|bottom|margin|padding)\b/i,
    );
    if (layoutTransition) {
      violations.push(
        makeViolation(
          'SLOP-I19',
          `Animação de propriedade de layout proibida (use apenas transform/opacity): ${layoutTransition[0]}`,
          file.path,
          layoutTransition[0],
        ),
      );
    }
  }

  // -------------------------------------------------------------------------
  // D6 – Acessibilidade (SLOP-I20..I23) → SLOP-G5
  // -------------------------------------------------------------------------
  for (const file of input.tsxFiles) {
    const clean = stripComments(file.content);

    for (const match of clean.matchAll(
      /<(?:div|span)\b(?:=>|[^<>])*\bonClick\s*=(?:=>|[^<>])*>/gi,
    )) {
      const tag = match[0];
      const matchIndex = match.index ?? 0;
      const after = clean.slice(matchIndex + tag.length, matchIndex + tag.length + 400);
      const isAccessibleDropzone =
        /\brole=["']button["']/.test(tag) &&
        /\bonKeyDown\s*=/.test(tag) &&
        /\bonDrop\s*=/.test(tag);
      const delegatesToInnerButton =
        !tag.endsWith('/>') && /<button\b(?:=>|[^<>])*\btype=["']button["']/i.test(after);
      if (!isAccessibleDropzone && !delegatesToInnerButton) {
        violations.push(
          makeViolation(
            'SLOP-I20',
            'Controle interativo em <div>/<span> com onClick detectado (P0: use <button> ou <a href>).',
            file.path,
            '<div onClick>',
          ),
        );
        break;
      }
    }

    const headingLevels: number[] = [];
    for (const match of clean.matchAll(/<h([1-6])\b|\bas=["']h([1-6])["']/gi)) {
      headingLevels.push(Number(match[1] ?? match[2]));
    }
    for (let i = 1; i < headingLevels.length; i += 1) {
      if (headingLevels[i] - headingLevels[i - 1] > 1) {
        violations.push(
          makeViolation(
            'SLOP-I21',
            `Salto na hierarquia de headings detectado: h${headingLevels[i - 1]} → h${headingLevels[i]}.`,
            file.path,
            `h${headingLevels[i - 1]}→h${headingLevels[i]}`,
          ),
        );
      }
    }

    for (const match of clean.matchAll(/<(?:input|Input)\b((?:=>|[^<>])*?)\/?>/g)) {
      const attrs = match[1] ?? '';
      if (/\btype=["']hidden["']/i.test(attrs)) continue;
      if (/\baria-hidden=["']true["']|\baria-hidden=\{true\}/i.test(attrs)) continue;
      if (/\{\.\.\.props\}/.test(attrs)) continue;
      const hasAriaLabel = /\baria-label(?:ledby)?=/.test(attrs);
      const idMatch = attrs.match(/\bid=["'{]([^"'}]+)["'}]/);
      const hasMatchingLabel =
        idMatch !== null &&
        (clean.includes(`htmlFor="${idMatch[1]}"`) ||
          clean.includes(`htmlFor='${idMatch[1]}'`) ||
          clean.includes(`htmlFor={${idMatch[1]}}`));
      const matchIndex = match.index ?? 0;
      const before = clean.slice(Math.max(0, matchIndex - 320), matchIndex);
      const after = clean.slice(matchIndex, matchIndex + match[0].length + 320);
      const lastLabelOpen = before.lastIndexOf('<label');
      const lastLabelClose = before.lastIndexOf('</label>');
      const isWrappedInLabel = lastLabelOpen > lastLabelClose && after.includes('</label>');
      if (!hasAriaLabel && !hasMatchingLabel && !isWrappedInLabel) {
        violations.push(
          makeViolation(
            'SLOP-I22',
            'Campo de entrada sem <label htmlFor>, aria-label ou aria-labelledby.',
            file.path,
            match[0],
          ),
        );
      }
    }

    for (const match of clean.matchAll(/<[^>]*\brole=["'](tab|switch|checkbox)["'][^>]*>/g)) {
      const tag = match[0];
      const role = match[1];
      const requiredAria = role === 'tab' ? 'aria-selected' : 'aria-checked';
      if (!tag.includes(requiredAria)) {
        violations.push(
          makeViolation(
            'SLOP-I23',
            `Elemento role="${role}" sem estado ARIA dinâmico obrigatório (${requiredAria}).`,
            file.path,
            role,
          ),
        );
      }
    }
  }

  // -------------------------------------------------------------------------
  // D7 — Propriedade e governança (SLOP-I24..I26) -> SLOP-G6
  // -------------------------------------------------------------------------
  const ownerMap = new Map<string, SlopComponentOwnershipEntry>();
  for (const entry of input.ownershipRegistry) {
    if (entry.name.trim() && entry.owner.trim()) {
      ownerMap.set(entry.name, entry);
    }
  }
  if (ownerMap.size === 0) {
    violations.push(
      makeViolation('SLOP-I24', 'Registro de propriedade de componentes ausente (fail-closed).'),
    );
  }

  const doNotCreateSet = new Set(input.doNotCreateList.map((item) => item.toLowerCase()));
  if (doNotCreateSet.size === 0) {
    violations.push(
      makeViolation('SLOP-I26', 'Lista explícita "não criar" ausente (fail-closed).'),
    );
  }

  for (const usage of input.componentUsages) {
    if (doNotCreateSet.has(usage.component.toLowerCase())) {
      violations.push(
        makeViolation(
          'SLOP-I26',
          `Padrão proibido da lista "não criar" detectado: ${usage.component}`,
          usage.file,
          usage.component,
        ),
      );
      continue;
    }

    const ownerEntry = ownerMap.get(usage.component);
    if (!ownerEntry) {
      violations.push(
        makeViolation(
          'SLOP-I24',
          `Componente sem proprietário registrado no contrato: ${usage.component}`,
          usage.file,
          usage.component,
        ),
      );
      continue;
    }

    if (ownerEntry.allowedProps && usage.props) {
      const allowed = new Set(ownerEntry.allowedProps);
      for (const prop of usage.props) {
        if (
          !allowed.has(prop) &&
          !prop.startsWith('aria-') &&
          !prop.startsWith('data-') &&
          prop !== 'key' &&
          prop !== 'ref'
        ) {
          violations.push(
            makeViolation(
              'SLOP-I25',
              `Prop inventada/não registrada "${prop}" no componente ${usage.component}.`,
              usage.file,
              `${usage.component}.${prop}`,
            ),
          );
        }
      }
    }
  }

  // -------------------------------------------------------------------------
  // D8 — Fragmentação e Tell Score (SLOP-I27..I28) -> SLOP-G6
  // -------------------------------------------------------------------------
  const forbiddenLibSet = new Set(
    SLOP_DESIGN_SPEC_CONTRACT.forbiddenCompetingLibraries.map((lib) => lib.toLowerCase()),
  );
  for (const dep of input.dependencies) {
    if (forbiddenLibSet.has(dep.toLowerCase())) {
      violations.push(
        makeViolation(
          'SLOP-I27',
          `Biblioteca de UI concorrente proibida detectada nas dependências: ${dep}`,
          'package.json',
          dep,
        ),
      );
    }
  }

  // -------------------------------------------------------------------------
  // D9 — Anti-padrões de AI Slop 2026 (SLOP-I29..I32) -> SLOP-G7
  // -------------------------------------------------------------------------
  violations.push(...collectSlopI29Violations(allSourceFiles));
  violations.push(...collectSlopI30Violations(input.proseMetrics));
  violations.push(...collectSlopI31Violations(input.tsxFiles, input.moduleSurfaceAudits));
  violations.push(...collectSlopI32Violations([...(input.docFiles ?? []), ...input.tsxFiles]));

  const threshold = input.tellScoreThreshold ?? SLOP_DESIGN_SPEC_CONTRACT.defaultTellScoreThreshold;
  const formulaWeights: Record<string, number> = {};
  const formulaTerms: string[] = [];
  if (g0Failed) {
    formulaWeights['SLOP-G0'] = 25;
    formulaTerms.push('SLOP-G0(25)');
  }
  const countByInvariant = new Map<SlopInvariantId, number>();
  for (const v of violations) {
    countByInvariant.set(v.invariantId, (countByInvariant.get(v.invariantId) ?? 0) + 1);
  }
  for (const [invId, count] of countByInvariant.entries()) {
    const weight = SLOP_INVARIANTS[invId].weight;
    formulaWeights[invId] = weight;
    formulaTerms.push(count > 1 ? `${count}*${invId}(${weight})` : `${invId}(${weight})`);
  }

  const rawScore =
    (g0Failed ? 25 : 0) +
    violations.reduce((sum, v) => sum + SLOP_INVARIANTS[v.invariantId].weight, 0);
  const tellScore = Math.min(100, rawScore);

  const tellScoreFormula: SlopTellScoreFormula = {
    weights: formulaWeights,
    computation:
      formulaTerms.length === 0
        ? '0'
        : `${formulaTerms.join(' + ')} = ${rawScore} → min(100, ${rawScore}) = ${tellScore}`,
    total: rawScore,
    tell_score: tellScore,
    note: 'Normalizado em [0, 100] com cap em 100: tell_score = min(100, total).',
  };

  if (tellScore > threshold) {
    violations.push(
      makeViolation(
        'SLOP-I28',
        `Tell Score ${tellScore} excedeu o limiar de CI (${threshold}).`,
        undefined,
        `${tellScore}>${threshold}`,
      ),
    );
  }

  // -------------------------------------------------------------------------
  // Agregação de contadores, gates SLOP-G0..G6 e veredito determinístico
  // -------------------------------------------------------------------------
  const dimensions: SlopDimensionCounts = {
    tokens: 0,
    typography: 0,
    color: 0,
    layout: 0,
    motion: 0,
    a11y: 0,
    ownership: 0,
    fragmentation: 0,
  };
  for (const violation of violations) {
    dimensions[violation.dimension] += 1;
  }

  const gateIds: readonly SlopGateId[] = [
    'SLOP-G0',
    'SLOP-G1',
    'SLOP-G2',
    'SLOP-G3',
    'SLOP-G4',
    'SLOP-G5',
    'SLOP-G6',
    'SLOP-G7',
  ];

  const gateResults: SlopGateResult[] = gateIds.map((gateId) => {
    const gateViolations = violations.filter((v) => v.gateId === gateId);
    const failed = gateId === 'SLOP-G0' ? g0Failed : gateViolations.length > 0;
    return {
      gateId,
      passed: !failed,
      rejectionCode: failed ? SLOP_GATES[gateId].rejectionCode : null,
      violations: gateViolations,
    };
  });

  const gates = Object.fromEntries(
    gateResults.map((result) => [result.gateId, result.passed ? 'PASS' : result.rejectionCode]),
  ) as SlopGateStatusMap;

  let verdict: SlopVerdict = 'PASS';
  if (gates['SLOP-G5'] !== 'PASS') {
    verdict = 'FAIL_A11Y';
  } else if (gates['SLOP-G3'] !== 'PASS') {
    verdict = 'FAIL_STRUCTURE';
  } else if (gateResults.some((r) => !r.passed)) {
    verdict = 'FAIL_SLOP';
  }

  const typeScaleOk = typeScaleFailureReasons.length === 0;
  const typeScaleFailureReason =
    typeScaleFailureReasons.length > 0 ? typeScaleFailureReasons.join('; ') : null;

  const report: SlopAuditReport = {
    commit: input.commit.trim() || 'UNSPECIFIED',
    design_spec_hash: computeDesignSpecHash(),
    tell_score: tellScore,
    tell_score_formula: tellScoreFormula,
    type_scale_ok: typeScaleOk,
    type_scale_failure_reason: typeScaleFailureReason,
    dimensions,
    verdict,
    gates,
  };

  return {
    report,
    gateResults,
    violations,
    passed: verdict === 'PASS',
  };
}

/**
 * Mede os contadores objetivos do modelo de ratchet contra o baseline congelado.
 */
export function measureSlopBaselineCounters(input: SlopAuditInput): SlopBaselineCounters {
  const contractedHexes = new Set(
    Array.from(stripComments(input.tokensCss).matchAll(/#[0-9a-f]{3,8}\b/gi), (m) =>
      m[0].toLowerCase(),
    ),
  );

  let hardcoded = 0;
  const uncontractedHexes = new Set<string>();
  let microText = 0;

  for (const file of input.cssFiles) {
    const clean = stripComments(file.content);
    for (const m of clean.matchAll(/#[0-9a-f]{3,8}\b/gi)) {
      hardcoded += 1;
      const lower = m[0].toLowerCase();
      if (!contractedHexes.has(lower)) {
        uncontractedHexes.add(lower);
      }
    }
    for (const _ of clean.matchAll(/\brgba?\(\s*\d+/gi)) {
      hardcoded += 1;
    }
    for (const m of clean.matchAll(/font-size\s*:\s*([0-9]+(?:\.[0-9]+)?)px/gi)) {
      if (Number(m[1]) < SLOP_DESIGN_SPEC_CONTRACT.minFontSizePx) {
        microText += 1;
      }
    }
  }

  for (const file of input.tsxFiles) {
    const clean = stripComments(file.content);
    for (const m of clean.matchAll(
      /\b(?:bg|text|border|p|px|py|m|mx|my|gap|rounded)-\[(?:#[0-9a-f]{3,8}|\d+px)\]/gi,
    )) {
      hardcoded += 1;
      const hex = m[0].match(/#[0-9a-f]{3,8}/i);
      if (hex) {
        const lower = hex[0].toLowerCase();
        if (!contractedHexes.has(lower)) {
          uncontractedHexes.add(lower);
        }
      }
    }
    for (const m of clean.matchAll(/\btext-\[([0-9]+)px\]/g)) {
      if (Number(m[1]) < SLOP_DESIGN_SPEC_CONTRACT.minFontSizePx) {
        microText += 1;
      }
    }
  }

  for (const size of input.typeScalePx) {
    if (!Number.isFinite(size) || size < SLOP_DESIGN_SPEC_CONTRACT.minFontSizePx) {
      microText += 1;
    }
  }

  let offScaleSpacing = 0;
  for (const spacing of input.spacingValuesPx) {
    if (
      !Number.isFinite(spacing) ||
      spacing < 0 ||
      spacing % SLOP_DESIGN_SPEC_CONTRACT.spacingGridPt !== 0
    ) {
      offScaleSpacing += 1;
    }
  }

  let radiusScalesMax = 0;
  for (const radii of Object.values(input.surfaceRadiiBySurface)) {
    const distinct = new Set(radii.map((r) => r.trim()).filter(Boolean));
    if (distinct.size > radiusScalesMax) {
      radiusScalesMax = distinct.size;
    }
  }

  const allSourceFiles: readonly SlopSourceFile[] = [...input.cssFiles, ...input.tsxFiles];
  const decorativeCosplayCount = collectSlopI29Violations(allSourceFiles).length;
  const proseBloatCount = collectSlopI30Violations(input.proseMetrics).length;
  const facadeSurfacesCount = collectSlopI31Violations(
    input.tsxFiles,
    input.moduleSurfaceAudits,
  ).length;
  const unverifiedClaimsCount = collectSlopI32Violations([
    ...(input.docFiles ?? []),
    ...input.tsxFiles,
  ]).length;

  return {
    hardcoded,
    distinct_uncontracted_hex: uncontractedHexes.size,
    micro_text: microText,
    off_scale_spacing: offScaleSpacing,
    radius_scales_max: radiusScalesMax,
    decorative_cosplay: decorativeCosplayCount,
    prose_bloat: proseBloatCount,
    facade_surfaces: facadeSurfacesCount,
    unverified_claims: unverifiedClaimsCount,
  };
}

/**
 * Avalia o gate anti-slop em modo `ratchet` (padrão: bloqueia apenas violações
 * *net-new* acima do baseline congelado ou regressão de hard gate) ou modo
 * `strict` (`--strict` para branches de release: bloqueia se `tell_score > 25`
 * ou qualquer hard gate falhar).
 */
export function evaluateSlopRatchetGate(
  input: SlopAuditInput,
  options: SlopRatchetGateOptions = {},
): SlopRatchetGateResult {
  const mode: SlopGateMode = options.mode ?? 'ratchet';
  const baseline: SlopBaseline = options.baseline ?? SLOP_BASELINE;
  const strictTellScoreThreshold =
    options.strictTellScoreThreshold ?? SLOP_STRICT_TELL_SCORE_THRESHOLD;

  const evaluation = evaluateSlopGates(input);
  const currentCounters = measureSlopBaselineCounters(input);

  const counterKeys: readonly (keyof SlopBaselineCounters)[] = [
    'hardcoded',
    'distinct_uncontracted_hex',
    'micro_text',
    'off_scale_spacing',
    'radius_scales_max',
    'decorative_cosplay',
    'prose_bloat',
    'facade_surfaces',
    'unverified_claims',
  ];

  const counterRegressions: SlopRatchetCounterRegression[] = [];
  for (const counter of counterKeys) {
    const current = currentCounters[counter];
    const base = baseline.counters[counter] ?? 0;
    if (current > base) {
      counterRegressions.push({
        counter,
        baseline: base,
        current,
        delta: current - base,
      });
    }
  }

  const hardGatesFailed = SLOP_HARD_GATES.filter(
    (gateId) => evaluation.report.gates[gateId] !== 'PASS',
  );
  const baselineHardFailedSet = new Set(baseline.hard_gates_failed);
  const hardGateRegressions = hardGatesFailed.filter(
    (gateId) => !baselineHardFailedSet.has(gateId),
  );
  const scoreGatesFailed = SLOP_SCORE_GATES.filter(
    (gateId) => evaluation.report.gates[gateId] !== 'PASS',
  );

  if (mode === 'strict') {
    const reasons: string[] = [];
    if (hardGatesFailed.length > 0) {
      reasons.push(`hard gates falhos: ${hardGatesFailed.join(', ')}`);
    }
    if (evaluation.report.tell_score > strictTellScoreThreshold) {
      reasons.push(
        `tell_score ${evaluation.report.tell_score} > limiar strict (${strictTellScoreThreshold})`,
      );
    }
    return {
      mode,
      passed: reasons.length === 0,
      baseline,
      currentCounters,
      counterRegressions,
      hardGatesFailed,
      hardGateRegressions,
      scoreGatesFailed,
      strictTellScoreThreshold,
      evaluation,
      reason: reasons.length > 0 ? reasons.join('; ') : null,
    };
  }

  const reasons: string[] = [];
  if (counterRegressions.length > 0) {
    reasons.push(
      `violações net-new acima do baseline: ${counterRegressions
        .map((r) => `${r.counter}=${r.current} > ${r.baseline} (+${r.delta})`)
        .join(', ')}`,
    );
  }
  if (hardGateRegressions.length > 0) {
    reasons.push(`regressão em hard gates: ${hardGateRegressions.join(', ')}`);
  }

  return {
    mode,
    passed: reasons.length === 0,
    baseline,
    currentCounters,
    counterRegressions,
    hardGatesFailed,
    hardGateRegressions,
    scoreGatesFailed,
    strictTellScoreThreshold,
    evaluation,
    reason: reasons.length > 0 ? reasons.join('; ') : null,
  };
}

export function evaluateSlopGate(
  input: SlopAuditInput,
  options: SlopRatchetGateOptions = {},
): SlopRatchetGateResult {
  return evaluateSlopRatchetGate(input, options);
}

function escapeYamlString(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

/**
 * Serializa um `SlopAuditReport` no formato determinístico `slop_audit_report.yaml`.
 */
export function serializeSlopAuditReportYaml(report: SlopAuditReport): string {
  const weightEntries = Object.entries(report.tell_score_formula.weights);
  const weightLines =
    weightEntries.length === 0
      ? ['  weights: {}']
      : ['  weights:', ...weightEntries.map(([key, weight]) => `    ${key}: ${weight}`)];

  const lines = [
    `commit: "${escapeYamlString(report.commit)}"`,
    `design_spec_hash: "${escapeYamlString(report.design_spec_hash)}"`,
    `tell_score: ${report.tell_score}`,
    'tell_score_formula:',
    ...weightLines,
    `  computation: "${escapeYamlString(report.tell_score_formula.computation)}"`,
    `  total: ${report.tell_score_formula.total}`,
    `  tell_score: ${report.tell_score_formula.tell_score}`,
    `  note: "${escapeYamlString(report.tell_score_formula.note)}"`,
    `type_scale_ok: ${report.type_scale_ok}`,
    `type_scale_failure_reason: ${
      report.type_scale_failure_reason === null
        ? 'null'
        : `"${escapeYamlString(report.type_scale_failure_reason)}"`
    }`,
    'dimensions:',
    ...SLOP_DIMENSIONS.map((dim) => `  ${dim}: ${report.dimensions[dim]}`),
    `verdict: ${report.verdict}`,
    'gates:',
    ...(
      [
        'SLOP-G0',
        'SLOP-G1',
        'SLOP-G2',
        'SLOP-G3',
        'SLOP-G4',
        'SLOP-G5',
        'SLOP-G6',
        'SLOP-G7',
      ] as const
    ).map((gateId) => `  ${gateId}: ${report.gates[gateId]}`),
  ];
  return `${lines.join('\n')}\n`;
}

const VALID_VERDICTS = new Set<SlopVerdict>(['PASS', 'FAIL_SLOP', 'FAIL_A11Y', 'FAIL_STRUCTURE']);
const VALID_GATE_VALUES = new Set<string>([
  'PASS',
  'REJECTED_BUILD',
  'REJECTED_TOKEN_VIOLATION',
  'REJECTED_READABILITY',
  'REJECTED_STRUCTURE_SLOP',
  'REJECTED_MOTION_VIOLATION',
  'REJECTED_A11Y_BLOCKER',
  'REJECTED_SLOP_THRESHOLD',
  'REJECTED_SUBSTANCE_SLOP',
]);

function unquoteYamlString(raw: string): string {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, '\\');
  }
  return trimmed;
}

/**
 * Valida (fail-closed) uma string `slop_audit_report.yaml`, verificando schema,
 * faixas numéricas, fórmula do `tell_score`, `type_scale_ok` + motivo nomeado,
 * 8 dimensões, gates `SLOP-G0..G6` e consistência de veredito.
 */
export function validateSlopAuditReportYaml(yaml: string): SlopYamlValidationResult {
  const errors: string[] = [];
  if (!yaml?.trim()) {
    return { valid: false, errors: ['YAML vazio ou ausente.'], report: null };
  }

  let commit = '';
  let designSpecHash = '';
  let tellScore: number | null = null;
  let typeScaleOk: boolean | null = null;
  let typeScaleFailureReason: string | null = null;
  let hasTypeScaleFailureReasonField = false;
  let verdict = '';
  let hasFormulaSection = false;
  const formulaWeights: Record<string, number> = {};
  let hasFormulaWeights = false;
  let formulaComputation = '';
  let formulaTotal: number | null = null;
  let formulaTellScore: number | null = null;
  let formulaNote = '';
  const dimensions: Partial<Record<SlopDimension, number>> = {};
  const gates: Partial<Record<SlopGateId, 'PASS' | SlopGateRejectionCode>> = {};

  let section: 'root' | 'dimensions' | 'gates' | 'tell_score_formula' | 'tell_score_weights' =
    'root';
  for (const rawLine of yaml.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (!rawLine.startsWith('  ')) {
      section = 'root';
      if (trimmed === 'dimensions:') {
        section = 'dimensions';
        continue;
      }
      if (trimmed === 'gates:') {
        section = 'gates';
        continue;
      }
      if (trimmed === 'tell_score_formula:') {
        section = 'tell_score_formula';
        hasFormulaSection = true;
        continue;
      }
      const sep = trimmed.indexOf(':');
      if (sep === -1) {
        errors.push(`Linha YAML malformada: ${trimmed}`);
        continue;
      }
      const key = trimmed.slice(0, sep).trim();
      const rawValue = trimmed.slice(sep + 1).trim();
      const value = unquoteYamlString(rawValue);
      if (key === 'commit') commit = value;
      else if (key === 'design_spec_hash') designSpecHash = value;
      else if (key === 'tell_score') tellScore = /^\d+$/.test(value) ? Number(value) : Number.NaN;
      else if (key === 'type_scale_ok') {
        if (rawValue === 'true') typeScaleOk = true;
        else if (rawValue === 'false') typeScaleOk = false;
        else errors.push(`Campo "type_scale_ok" deve ser booleano (obtido: ${rawValue}).`);
      } else if (key === 'type_scale_failure_reason') {
        hasTypeScaleFailureReasonField = true;
        typeScaleFailureReason = rawValue === 'null' || rawValue === '' ? null : value;
      } else if (key === 'verdict') verdict = value;
      continue;
    }

    if (rawLine.startsWith('    ') && section === 'tell_score_weights') {
      const sep = trimmed.indexOf(':');
      if (sep === -1) {
        errors.push(`Peso malformado em tell_score_formula.weights: ${trimmed}`);
        continue;
      }
      const key = trimmed.slice(0, sep).trim();
      const value = trimmed.slice(sep + 1).trim();
      const num = /^\d+$/.test(value) ? Number(value) : Number.NaN;
      if (!Number.isInteger(num) || num < 0) {
        errors.push(`Peso inválido em tell_score_formula.weights.${key}: ${value}`);
      } else {
        formulaWeights[key] = num;
      }
      continue;
    }

    if (section === 'tell_score_weights') {
      section = 'tell_score_formula';
    }

    const sep = trimmed.indexOf(':');
    if (sep === -1) {
      errors.push(`Subchave YAML malformada: ${trimmed}`);
      continue;
    }
    const key = trimmed.slice(0, sep).trim();
    const rawValue = trimmed.slice(sep + 1).trim();
    const value = unquoteYamlString(rawValue);

    if (section === 'tell_score_formula') {
      if (key === 'weights') {
        hasFormulaWeights = true;
        if (rawValue === '{}') {
          section = 'tell_score_formula';
        } else if (rawValue === '') {
          section = 'tell_score_weights';
        } else {
          errors.push(`Campo tell_score_formula.weights malformado: ${rawValue}`);
        }
      } else if (key === 'computation') {
        formulaComputation = value;
      } else if (key === 'total') {
        formulaTotal = /^\d+$/.test(value) ? Number(value) : Number.NaN;
      } else if (key === 'tell_score') {
        formulaTellScore = /^\d+$/.test(value) ? Number(value) : Number.NaN;
      } else if (key === 'note') {
        formulaNote = value;
      }
    } else if (section === 'dimensions') {
      if ((SLOP_DIMENSIONS as readonly string[]).includes(key)) {
        dimensions[key as SlopDimension] = /^\d+$/.test(value) ? Number(value) : Number.NaN;
      }
    } else if (section === 'gates') {
      if (key in SLOP_GATES && VALID_GATE_VALUES.has(value)) {
        gates[key as SlopGateId] = value as 'PASS' | SlopGateRejectionCode;
      } else {
        errors.push(`Gate inválido no YAML: ${key}: ${value}`);
      }
    }
  }

  if (!commit) errors.push('Campo obrigatório "commit" ausente ou vazio.');
  if (!/^sha256:[0-9a-f]{64}$/.test(designSpecHash)) {
    errors.push(`Campo "design_spec_hash" inválido: "${designSpecHash}".`);
  }
  if (tellScore === null || !Number.isInteger(tellScore) || tellScore < 0 || tellScore > 100) {
    errors.push(`Campo "tell_score" deve ser inteiro entre 0 e 100 (obtido: ${tellScore}).`);
  }

  if (!hasFormulaSection) {
    errors.push('Seção obrigatória "tell_score_formula" ausente no YAML.');
  } else {
    if (!hasFormulaWeights) {
      errors.push('Campo obrigatório "tell_score_formula.weights" ausente no YAML.');
    }
    if (!formulaComputation) {
      errors.push('Campo obrigatório "tell_score_formula.computation" ausente ou vazio.');
    }
    if (formulaTotal === null || !Number.isInteger(formulaTotal) || formulaTotal < 0) {
      errors.push(
        `Campo "tell_score_formula.total" deve ser inteiro >= 0 (obtido: ${formulaTotal}).`,
      );
    }
    if (
      formulaTellScore === null ||
      !Number.isInteger(formulaTellScore) ||
      formulaTellScore < 0 ||
      formulaTellScore > 100
    ) {
      errors.push(
        `Campo "tell_score_formula.tell_score" deve ser inteiro entre 0 e 100 (obtido: ${formulaTellScore}).`,
      );
    } else if (formulaTotal !== null && Math.min(100, formulaTotal) !== formulaTellScore) {
      errors.push(
        `Inconsistência em tell_score_formula: min(100, ${formulaTotal}) !== ${formulaTellScore}.`,
      );
    } else if (tellScore !== null && formulaTellScore !== tellScore) {
      errors.push(
        `Inconsistência entre tell_score (${tellScore}) e tell_score_formula.tell_score (${formulaTellScore}).`,
      );
    }
    if (!formulaNote) {
      errors.push('Campo obrigatório "tell_score_formula.note" ausente ou vazio.');
    }
  }

  if (typeScaleOk === null) {
    errors.push('Campo obrigatório "type_scale_ok" ausente no YAML.');
  } else {
    if (!hasTypeScaleFailureReasonField) {
      errors.push('Campo obrigatório "type_scale_failure_reason" ausente no YAML.');
    } else if (!typeScaleOk && !typeScaleFailureReason) {
      errors.push(
        'Inconsistência fail-closed: type_scale_ok: false exige type_scale_failure_reason nomeado.',
      );
    } else if (typeScaleOk && typeScaleFailureReason !== null) {
      errors.push(
        'Inconsistência fail-closed: type_scale_ok: true não pode emitir type_scale_failure_reason.',
      );
    }
  }

  for (const dim of SLOP_DIMENSIONS) {
    const count = dimensions[dim];
    if (count === undefined || !Number.isInteger(count) || count < 0) {
      errors.push(`Contador de dimensão "${dim}" ausente ou inválido.`);
    }
  }

  if (!VALID_VERDICTS.has(verdict as SlopVerdict)) {
    errors.push(`Veredito inválido: "${verdict}".`);
  }

  const gateIds: readonly SlopGateId[] = [
    'SLOP-G0',
    'SLOP-G1',
    'SLOP-G2',
    'SLOP-G3',
    'SLOP-G4',
    'SLOP-G5',
    'SLOP-G6',
    'SLOP-G7',
  ];
  for (const gateId of gateIds) {
    if (!gates[gateId]) {
      errors.push(`Status do gate "${gateId}" ausente no YAML.`);
    }
  }

  if (errors.length === 0) {
    const typedDimensions = dimensions as SlopDimensionCounts;
    const typedGates = gates as SlopGateStatusMap;
    const totalViolations = SLOP_DIMENSIONS.reduce((acc, dim) => acc + typedDimensions[dim], 0);
    const anyGateFailed = gateIds.some((g) => typedGates[g] !== 'PASS');
    if (verdict === 'PASS' && (totalViolations > 0 || anyGateFailed)) {
      errors.push('Inconsistência fail-closed: verdict PASS com violações ou gates reprovados.');
    }
    if (verdict === 'FAIL_A11Y' && typedDimensions.a11y === 0 && typedGates['SLOP-G5'] === 'PASS') {
      errors.push('Inconsistência fail-closed: verdict FAIL_A11Y sem falha em a11y/SLOP-G5.');
    }
    if (
      verdict === 'FAIL_STRUCTURE' &&
      typedDimensions.layout === 0 &&
      typedGates['SLOP-G3'] === 'PASS'
    ) {
      errors.push(
        'Inconsistência fail-closed: verdict FAIL_STRUCTURE sem falha em layout/SLOP-G3.',
      );
    }

    if (errors.length === 0) {
      return {
        valid: true,
        errors: [],
        report: {
          commit,
          design_spec_hash: designSpecHash,
          tell_score: tellScore as number,
          tell_score_formula: {
            weights: formulaWeights,
            computation: formulaComputation,
            total: formulaTotal as number,
            tell_score: formulaTellScore as number,
            note: formulaNote,
          },
          type_scale_ok: typeScaleOk as boolean,
          type_scale_failure_reason: typeScaleFailureReason,
          dimensions: typedDimensions,
          verdict: verdict as SlopVerdict,
          gates: typedGates,
        },
      };
    }
  }

  return { valid: false, errors, report: null };
}
