import { describe, expect, it } from 'vitest';

import { USF_VIEWS, type UsfViewId } from './usf-studio-model';
import {
  buildUsfViewSearch,
  buildVerifierModeSearch,
  parseUsfViewSearch,
  parseVerifierMode,
} from './verifier-mode';

describe('verifier-mode URL helpers', () => {
  it('parseVerifierMode interpreta modos válidos e aplica fallback fail-closed para ovb', () => {
    expect(parseVerifierMode('')).toBe('ovb');
    expect(parseVerifierMode('?mode=ovb')).toBe('ovb');
    expect(parseVerifierMode('?mode=gguf')).toBe('gguf');
    expect(parseVerifierMode('?mode=legacy-json')).toBe('legacy-json');
    expect(parseVerifierMode('?mode=trust-roots')).toBe('trust-roots');
    expect(parseVerifierMode('?mode=usf-studio')).toBe('usf-studio');
    expect(parseVerifierMode('?mode=invalido')).toBe('ovb');
    expect(parseVerifierMode('?mode=USF-STUDIO')).toBe('ovb');
  });

  it('buildVerifierModeSearch limpa automaticamente usfView ao sair de usf-studio', () => {
    expect(buildVerifierModeSearch('?mode=usf-studio&usfView=ipc-rpc', 'ovb')).toBe('');
    expect(buildVerifierModeSearch('?foo=1&mode=usf-studio&usfView=ipc-rpc', 'gguf')).toBe(
      '?foo=1&mode=gguf',
    );
    expect(buildVerifierModeSearch('?mode=usf-studio&usfView=conformance', 'legacy-json')).toBe(
      '?mode=legacy-json',
    );
    expect(buildVerifierModeSearch('?mode=usf-studio&usfView=agi-governance', 'trust-roots')).toBe(
      '?mode=trust-roots',
    );
    expect(buildVerifierModeSearch('?mode=usf-studio&usfView=ipc-rpc', 'usf-studio')).toBe(
      '?mode=usf-studio&usfView=ipc-rpc',
    );
  });

  it('parseUsfViewSearch aceita todas as 13 visões canônicas de USF_VIEWS', () => {
    for (const view of USF_VIEWS) {
      expect(parseUsfViewSearch(`?mode=usf-studio&usfView=${view.id}`)).toBe(view.id);
    }
  });

  it('parseUsfViewSearch aplica fallback fail-closed para workspace quando ausente ou inválido', () => {
    expect(parseUsfViewSearch('')).toBe('workspace');
    expect(parseUsfViewSearch('?mode=usf-studio')).toBe('workspace');
    expect(parseUsfViewSearch('?mode=usf-studio&usfView=')).toBe('workspace');
    expect(parseUsfViewSearch('?mode=usf-studio&usfView=invalido')).toBe('workspace');
    expect(parseUsfViewSearch('?mode=usf-studio&usfView=IPC-RPC')).toBe('workspace');
    expect(parseUsfViewSearch('?mode=usf-studio&usfView=__proto__')).toBe('workspace');
    expect(parseUsfViewSearch('?mode=usf-studio&usfView=constructor')).toBe('workspace');
    expect(parseUsfViewSearch('?mode=usf-studio&usfView=toString')).toBe('workspace');
  });

  it('buildUsfViewSearch atualiza usfView, normaliza workspace e preserva demais parâmetros', () => {
    expect(buildUsfViewSearch('?mode=usf-studio', 'ipc-rpc')).toBe(
      '?mode=usf-studio&usfView=ipc-rpc',
    );
    expect(buildUsfViewSearch('?ref=audit&mode=usf-studio&usfView=ipc-rpc', 'xcf-review')).toBe(
      '?ref=audit&mode=usf-studio&usfView=xcf-review',
    );
    expect(buildUsfViewSearch('?mode=usf-studio&usfView=ipc-rpc', 'workspace')).toBe(
      '?mode=usf-studio',
    );
    expect(buildUsfViewSearch('?usfView=ipc-rpc', 'workspace')).toBe('');
    expect(buildUsfViewSearch('', 'agi-cognition')).toBe('?usfView=agi-cognition');
    expect(buildUsfViewSearch('?mode=usf-studio', 'invalido' as UsfViewId)).toBe(
      '?mode=usf-studio',
    );
  });
});
