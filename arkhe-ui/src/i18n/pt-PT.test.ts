import { describe, expect, it } from 'vitest';

import { PT_PT } from './pt-PT';

const FORBIDDEN_PATTERNS: readonly { name: string; pattern: RegExp }[] = [
  { name: 'crase literal (`)', pattern: /`/ },
  { name: 'crate interno arkhe-verify-wasm', pattern: /arkhe-verify-wasm/i },
  { name: 'comando IPC inspect_gguf_model', pattern: /inspect_gguf_model/i },
  {
    name: 'comando de plugin plugin:hashtree-updater|check',
    pattern: /plugin:hashtree-updater\|check/i,
  },
  { name: 'comando CLI npm run tauri:dev', pattern: /npm run tauri:dev/i },
  { name: 'termo inglês trust root', pattern: /\btrust root\b/i },
  { name: 'termo PT-BR arquivo', pattern: /\barquivos?\b/i },
  { name: 'termo PT-BR artefatos', pattern: /\bartefatos?\b/i },
  { name: 'termo PT-BR inspecionar', pattern: /\binspecionar\b/i },
];

function collectStrings(node: unknown, path = 'PT_PT'): Array<{ path: string; value: string }> {
  if (typeof node === 'string') {
    return [{ path, value: node }];
  }
  if (typeof node === 'function') {
    const sample =
      node.length === 1
        ? (node as (arg: string) => string)('exemplo')
        : (node as (a: string, b: string) => string)('1', '2');
    return typeof sample === 'string' ? [{ path: `${path}()`, value: sample }] : [];
  }
  if (typeof node === 'object' && node !== null) {
    return Object.entries(node).flatMap(([key, value]) => collectStrings(value, `${path}.${key}`));
  }
  return [];
}

describe('PT_PT message catalog', () => {
  const allEntries = collectStrings(PT_PT);

  it('contém entradas não vazias em todo o catálogo', () => {
    expect(allEntries.length).toBeGreaterThan(40);
    for (const entry of allEntries) {
      expect(entry.value.trim(), `${entry.path} não deve estar vazio`).not.toBe('');
    }
  });

  it('não contém crases literais, nomes de crates, comandos IPC, comandos CLI ou grafia PT-BR', () => {
    for (const entry of allEntries) {
      for (const rule of FORBIDDEN_PATTERNS) {
        expect(
          rule.pattern.test(entry.value),
          `${entry.path} ("${entry.value}") não pode conter ${rule.name}`,
        ).toBe(false);
      }
    }
  });

  it('usa vocabulário PT-PT consistente nos separadores de navegação e rótulos principais', () => {
    expect(PT_PT.shell.sideNav.tabs.artifacts).toBe('Artefactos');
    expect(PT_PT.shell.sideNav.tabs.ledger).toBe('Registo');
    expect(PT_PT.shell.sideNav.tabs.gates).toBe('Portões');
    expect(PT_PT.shell.sideNav.tabs.wormgraph).toBe('Grafo');
    expect(PT_PT.shell.topNav.rootValidated).toBe('Raiz de confiança validada');
    expect(PT_PT.app.ggufForm.submitButton).toBe('Inspeccionar');
    expect(PT_PT.app.ggufForm.pathLabel).toBe('Caminho do ficheiro');
    expect(PT_PT.app.updatesCard.title).toBe('Actualizações da aplicação');
  });
});
