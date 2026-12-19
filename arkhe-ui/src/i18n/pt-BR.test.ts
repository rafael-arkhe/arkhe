import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

import { PT_BR } from './pt-BR';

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
  { name: 'termo inglês WASM Runtime', pattern: /\bWASM Runtime\b/i },
  { name: 'rótulo inglês Terminal Root', pattern: /\bTerminal Root\b/i },
  { name: 'rótulo inglês Kernel Shield', pattern: /\bKernel Shield\b/i },
  { name: 'rótulo inglês Vault Locked', pattern: /\bVault Locked\b/i },
  { name: 'termo inglês timeout', pattern: /\btimeout\b/i },
  { name: 'termo PT-PT ficheiro', pattern: /\bficheiros?\b/i },
  { name: 'termo PT-PT registo', pattern: /\bregistos?\b/i },
  {
    name: 'termo PT-PT inspecção/inspeccionar',
    pattern: /\binspecç(?:ão|ões)\b|\binspeccionar\b/i,
  },
  {
    name: 'termo PT-PT actualização/actualizado',
    pattern: /\bactualiza(?:ç(?:ão|ões)|d[oa]s?|r)\b/i,
  },
  { name: 'termo PT-PT descarregar', pattern: /\bdescarreg(?:ar|ando|amento)\b/i },
  { name: 'termo PT-PT protecção', pattern: /\bprotecç(?:ão|ões)\b/i },
  { name: 'termo PT-PT artefactos', pattern: /\bartefactos?\b/i },
  { name: 'termo PT-PT sistema operativo', pattern: /\bsistema operativo\b/i },
  {
    name: 'construção PT-PT "a carregar/a verificar/a ler"',
    pattern: /\ba (?:carregar|verificar|ler)\b/i,
  },
];

function collectStrings(node: unknown, path = 'PT_BR'): Array<{ path: string; value: string }> {
  if (typeof node === 'string') {
    return [{ path, value: node }];
  }
  if (typeof node === 'function') {
    const args =
      node.length === 1
        ? ['exemplo']
        : Array.from({ length: Math.max(node.length, 2) }, (_, index) => String(index + 1));
    const sample = (node as (...params: string[]) => string)(...args);
    return typeof sample === 'string' ? [{ path: `${path}()`, value: sample }] : [];
  }
  if (typeof node === 'object' && node !== null) {
    return Object.entries(node).flatMap(([key, value]) => collectStrings(value, `${path}.${key}`));
  }
  return [];
}

describe('PT_BR message catalog', () => {
  const allEntries = collectStrings(PT_BR);

  it('contém entradas não vazias em todo o catálogo', () => {
    expect(allEntries.length).toBeGreaterThan(40);
    for (const entry of allEntries) {
      expect(entry.value.trim(), `${entry.path} não deve estar vazio`).not.toBe('');
    }
  });

  it('não contém crases literais, nomes de crates, comandos IPC, comandos CLI, termos PT-PT ou rótulos em inglês', () => {
    for (const entry of allEntries) {
      for (const rule of FORBIDDEN_PATTERNS) {
        expect(
          rule.pattern.test(entry.value),
          `${entry.path} ("${entry.value}") não pode conter ${rule.name}`,
        ).toBe(false);
      }
    }
  });

  it('usa vocabulário PT-BR consistente nos separadores de navegação e rótulos principais', () => {
    expect(PT_BR.shell.sideNav.tabs.artifacts).toBe('Artefatos');
    expect(PT_BR.shell.sideNav.tabs.ledger).toBe('Registro');
    expect(PT_BR.shell.sideNav.tabs.gates).toBe('Portões');
    expect(PT_BR.shell.sideNav.tabs.wormgraph).toBe('Grafo');
    expect(PT_BR.shell.topNav.rootValidated).toBe('Raiz de confiança validada');
    expect(PT_BR.shell.topNav.actions.terminal).toBe('Terminal do sistema');
    expect(PT_BR.shell.topNav.actions.shield).toBe('Proteção do núcleo');
    expect(PT_BR.shell.topNav.actions.vault).toBe('Cofre bloqueado');
    expect(PT_BR.app.ggufForm.submitButton).toBe('Inspecionar');
    expect(PT_BR.app.ggufForm.pathLabel).toBe('Caminho do arquivo');
    expect(PT_BR.app.updatesCard.title).toBe('Atualizações do aplicativo');
    expect(PT_BR.app.ovb.wasmReady).toBe('Verificador local: pronto');
    expect(PT_BR.app.ovb.phases.file_integrity).toBe('5. Integridade de arquivos');
  });

  it('não expõe jargão de runtime (WASM, WebAssembly, Web Worker) no catálogo OVB', () => {
    const ovbEntries = collectStrings(PT_BR.app.ovb, 'PT_BR.app.ovb');
    for (const entry of ovbEntries) {
      expect(
        /\b(?:wasm|webassembly|web worker)\b/i.test(entry.value),
        `${entry.path} ("${entry.value}") não deve mencionar WASM, WebAssembly ou Web Worker`,
      ).toBe(false);
    }
  });

  it('localiza todas as 10 fases OVB em pt-BR sem jargão de runtime (WASM, WebAssembly, Web Worker)', () => {
    const ovbEntries = collectStrings(PT_BR.app.ovb, 'PT_BR.app.ovb');
    const jargonRules = [
      { name: 'jargão WASM', pattern: /\bWASM\b/i },
      { name: 'jargão WebAssembly', pattern: /\bWebAssembly\b/i },
      { name: 'jargão Web Worker', pattern: /\bWeb Worker\b/i },
    ];
    for (const entry of ovbEntries) {
      for (const rule of jargonRules) {
        expect(
          rule.pattern.test(entry.value),
          `${entry.path} ("${entry.value}") não pode conter ${rule.name}`,
        ).toBe(false);
      }
    }

    expect(Object.keys(PT_BR.app.ovb.phases)).toHaveLength(10);
    expect(PT_BR.app.ovb.phases.file_integrity).toBe('5. Integridade de arquivos');
    expect(PT_BR.app.ovb.wasmReady).toBe('Verificador local: pronto');
  });

  it('expõe os 5 rótulos tau ACAL e o aviso observacional em PT_BR', () => {
    expect(PT_BR.cockpit.acalTau).toEqual({
      CONFIRMADO: 'CONFIRMADO',
      REPORTADO: 'REPORTADO',
      DERIVADO: 'DERIVADO',
      HIPOTESE: 'HIPÓTESE',
      NAO_ENCONTRADO: 'NÃO ENCONTRADO',
    });
    expect(PT_BR.cockpit.observationalOnlyNotice).toContain('observacional');
    expect(PT_BR.cockpit.observationalOnlyNotice).toContain('não comprova consciência fenomenal');
    expect(PT_BR.cockpit.functionalIndicatorNotice).toMatch(/não implicam consciência fenomenal/i);
  });

  it('valida catedral.pt-BR.json sem termos proibidos e com legenda não fenomenal', () => {
    const catedralPath = path.resolve(
      import.meta.dirname,
      '../../../i18n/catalogs/catedral.pt-BR.json',
    );
    const raw = fs.readFileSync(catedralPath, 'utf8');
    const parsed = JSON.parse(raw) as { messages?: Record<string, string> };
    const messages = parsed.messages ?? {};

    expect(raw).not.toContain('CONSCIÊNCIA: Fail-Closed Estrito');
    expect(raw).not.toContain('[CONFIRMED]');
    expect(messages['catedral.v280.phi_epistemic_notice']).toMatch(/funcional/i);
    expect(messages['catedral.v280.phi_epistemic_notice']).toMatch(/fenomenal/i);
    expect(messages['catedral.web.phi_epistemic_notice']).toMatch(/funcional/i);
    expect(messages['catedral.web.phi_epistemic_notice']).toMatch(/fenomenal/i);
  });
});
