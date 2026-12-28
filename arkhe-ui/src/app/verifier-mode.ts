import type { UsfViewId } from './usf-studio-model';

export type VerifierMode = 'ovb' | 'gguf' | 'legacy-json' | 'trust-roots' | 'usf-studio';

const DEFAULT_VERIFIER_MODE: VerifierMode = 'ovb';
const MODE_QUERY_PARAM = 'mode';
const DEFAULT_USF_VIEW: UsfViewId = 'workspace';
const USF_VIEW_QUERY_PARAM = 'usfView';

const VALID_USF_VIEWS: Readonly<Record<UsfViewId, true>> = {
  workspace: true,
  'dependency-graph': true,
  'execution-debugger': true,
  'policy-mount': true,
  'artifacts-worm': true,
  conformance: true,
  'xcf-review': true,
  'trust-identity': true,
  'ipc-rpc': true,
  'agi-cognition': true,
  'agi-execution': true,
  'agi-evaluation': true,
  'agi-governance': true,
};

function isValidUsfView(value: string | null): value is UsfViewId {
  return value !== null && Object.hasOwn(VALID_USF_VIEWS, value);
}

/**
 * Extrai o modo ativo do verificador a partir da query string (`?mode=`).
 * Aplica fallback fail-closed para `'ovb'` quando o parâmetro está ausente ou é inválido.
 */
export function parseVerifierMode(search: string): VerifierMode {
  const params = new URLSearchParams(search);
  const rawMode = params.get(MODE_QUERY_PARAM);
  if (
    rawMode === 'ovb' ||
    rawMode === 'gguf' ||
    rawMode === 'legacy-json' ||
    rawMode === 'trust-roots' ||
    rawMode === 'usf-studio'
  ) {
    return rawMode;
  }
  return DEFAULT_VERIFIER_MODE;
}

/**
 * Constrói a próxima query string preservando os demais parâmetros da URL.
 * O modo padrão `'ovb'` remove o parâmetro `mode` para manter a URL normalizada.
 * Ao sair de `'usf-studio'`, remove automaticamente o parâmetro `usfView`.
 */
export function buildVerifierModeSearch(currentSearch: string, mode: VerifierMode): string {
  const params = new URLSearchParams(currentSearch);
  if (
    mode === 'gguf' ||
    mode === 'legacy-json' ||
    mode === 'trust-roots' ||
    mode === 'usf-studio'
  ) {
    params.set(MODE_QUERY_PARAM, mode);
  } else {
    params.delete(MODE_QUERY_PARAM);
  }
  if (mode !== 'usf-studio') {
    params.delete(USF_VIEW_QUERY_PARAM);
  }
  const serialized = params.toString();
  return serialized.length > 0 ? `?${serialized}` : '';
}

/**
 * Extrai a visão ativa do USF P7 Studio a partir da query string (`?usfView=`).
 * Aplica fallback fail-closed para `'workspace'` quando o parâmetro está ausente ou é inválido.
 */
export function parseUsfViewSearch(search: string): UsfViewId {
  const params = new URLSearchParams(search);
  const rawView = params.get(USF_VIEW_QUERY_PARAM);
  return isValidUsfView(rawView) ? rawView : DEFAULT_USF_VIEW;
}

/**
 * Constrói a próxima query string para `?usfView=` preservando os demais parâmetros da URL.
 * A visão padrão `'workspace'` remove o parâmetro `usfView` para manter a URL normalizada.
 */
export function buildUsfViewSearch(currentSearch: string, view: UsfViewId): string {
  const params = new URLSearchParams(currentSearch);
  if (isValidUsfView(view) && view !== DEFAULT_USF_VIEW) {
    params.set(USF_VIEW_QUERY_PARAM, view);
  } else {
    params.delete(USF_VIEW_QUERY_PARAM);
  }
  const serialized = params.toString();
  return serialized.length > 0 ? `?${serialized}` : '';
}
