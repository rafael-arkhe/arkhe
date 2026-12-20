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
// Especificação Formal Anti-Slop: SLOP-I1..I28, SLOP-G0..G6 e slop_audit_report.yaml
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
  | 'SLOP-I28';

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
  | 'REJECTED_SLOP_SCORE';

export type SlopGateId =
  | 'SLOP-G0'
  | 'SLOP-G1'
  | 'SLOP-G2'
  | 'SLOP-G3'
  | 'SLOP-G4'
  | 'SLOP-G5'
  | 'SLOP-G6';

export type SlopGateRejectionCode =
  | 'REJECTED_BUILD'
  | 'REJECTED_TOKEN_VIOLATION'
  | 'REJECTED_READABILITY'
  | 'REJECTED_STRUCTURE_SLOP'
  | 'REJECTED_MOTION_VIOLATION'
  | 'REJECTED_A11Y_BLOCKER'
  | 'REJECTED_SLOP_THRESHOLD';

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

export interface SlopAuditReport {
  readonly commit: string;
  readonly design_spec_hash: string;
  readonly tell_score: number;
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

export interface SlopAuditInput {
  readonly commit: string;
  readonly buildOk: boolean;
  readonly tokensCss: string;
  readonly baselineRequiredTokens: readonly string[];
  readonly cssFiles: readonly SlopSourceFile[];
  readonly tsxFiles: readonly SlopSourceFile[];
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
    description: 'Tell Score (0-100) dentro do limiar de CI.',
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
  requiredCssTokens: [
    '--type-floor',
    '--space-unit',
    '--shape-lock-max-radii',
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
