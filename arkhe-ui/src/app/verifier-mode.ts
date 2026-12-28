export type VerifierMode = 'ovb' | 'gguf' | 'legacy-json' | 'trust-roots' | 'usf-studio';

const DEFAULT_VERIFIER_MODE: VerifierMode = 'ovb';
const MODE_QUERY_PARAM = 'mode';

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
  const serialized = params.toString();
  return serialized.length > 0 ? `?${serialized}` : '';
}
