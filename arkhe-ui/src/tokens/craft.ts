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
  durationMs: 0.01,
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
