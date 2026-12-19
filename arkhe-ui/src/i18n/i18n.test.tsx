import axe from 'axe-core';
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { click, render } from '../../test/render';
import { ModeToggle } from '../components/shell/ModeToggle';
import { ThemeToggle } from '../components/shell/ThemeToggle';
import { TopNav } from '../components/shell/TopNav';
import { EN } from './en';
import { LocaleProvider, useDocumentTitle, useLocale } from './LocaleProvider';
import { PT_BR } from './pt-BR';
import { PT_PT } from './pt-PT';
import {
  DEFAULT_LOCALE,
  LOCALE_STORAGE_KEY,
  SUPPORTED_LOCALES,
  type SupportedLocale,
} from './types';

function collectShape(node: unknown, path = ''): Map<string, string> {
  const result = new Map<string, string>();
  if (typeof node === 'string') {
    result.set(path, 'string');
    return result;
  }
  if (typeof node === 'function') {
    result.set(path, `function(${node.length})`);
    return result;
  }
  if (typeof node === 'object' && node !== null) {
    for (const [key, value] of Object.entries(node)) {
      const nextPath = path ? `${path}.${key}` : key;
      for (const [k, v] of collectShape(value, nextPath)) {
        result.set(k, v);
      }
    }
  }
  return result;
}

function collectStrings(node: unknown, path: string): Array<{ path: string; value: string }> {
  if (typeof node === 'string') {
    return [{ path, value: node }];
  }
  if (typeof node === 'function') {
    const args = Array.from({ length: node.length }, (_, i) => (i === 0 ? 'exemplo' : 2));
    const sample = (node as (...params: unknown[]) => unknown)(...args);
    return typeof sample === 'string' ? [{ path: `${path}()`, value: sample }] : [];
  }
  if (typeof node === 'object' && node !== null) {
    return Object.entries(node).flatMap(([key, value]) => collectStrings(value, `${path}.${key}`));
  }
  return [];
}

const SHARED_FORBIDDEN_PATTERNS: readonly { name: string; pattern: RegExp }[] = [
  { name: 'crase literal (`)', pattern: /`/ },
  { name: 'crate interno arkhe-verify-wasm', pattern: /arkhe-verify-wasm/i },
  { name: 'comando IPC inspect_gguf_model', pattern: /inspect_gguf_model/i },
  {
    name: 'comando de plugin plugin:hashtree-updater|check',
    pattern: /plugin:hashtree-updater\|check/i,
  },
  { name: 'comando CLI npm run tauri:dev', pattern: /npm run tauri:dev/i },
];

const PT_BR_FORBIDDEN_PATTERNS: readonly { name: string; pattern: RegExp }[] = [
  ...SHARED_FORBIDDEN_PATTERNS,
  { name: 'termo inglês trust root', pattern: /\btrust root\b/i },
  { name: 'termo inglês client-side', pattern: /\bclient-side\b/i },
  { name: 'termo inglês Terminal Root', pattern: /\bTerminal Root\b/ },
  { name: 'termo inglês Kernel Shield', pattern: /\bKernel Shield\b/ },
  { name: 'termo inglês Vault Locked', pattern: /\bVault Locked\b/ },
  { name: 'termo PT-PT ficheiro', pattern: /\bficheiros?\b/i },
  { name: 'termo PT-PT artefacto', pattern: /\bartefactos?\b/i },
  { name: 'termo PT-PT utilizador', pattern: /\butilizador(es)?\b/i },
  { name: 'termo PT-PT actualização', pattern: /\bactualizaç/i },
  { name: 'termo PT-PT inspecção', pattern: /\binspecç/i },
  { name: 'termo PT-PT inspecionar com cc', pattern: /\binspeccion/i },
  { name: 'termo PT-PT excepção', pattern: /\bexcepç/i },
  { name: 'termo PT-PT selecção', pattern: /\bselecç/i },
  { name: 'termo PT-PT ecrã', pattern: /\becrã/i },
  { name: 'termo PT-PT acção', pattern: /\bacç(ão|ões)\b/i },
  { name: 'termo PT-PT registo', pattern: /\bregistos?\b/i },
];

const PT_PT_FORBIDDEN_PATTERNS: readonly { name: string; pattern: RegExp }[] = [
  ...SHARED_FORBIDDEN_PATTERNS,
  { name: 'termo inglês trust root', pattern: /\btrust root\b/i },
  { name: 'termo inglês client-side', pattern: /\bclient-side\b/i },
  { name: 'termo inglês Terminal Root', pattern: /\bTerminal Root\b/ },
  { name: 'termo inglês Kernel Shield', pattern: /\bKernel Shield\b/ },
  { name: 'termo inglês Vault Locked', pattern: /\bVault Locked\b/ },
  { name: 'termo PT-BR arquivo', pattern: /\barquivos?\b/i },
  { name: 'termo PT-BR artefato', pattern: /\bartefatos?\b/i },
  { name: 'termo PT-BR inspecionar', pattern: /\binspecionar\b/i },
  { name: 'termo PT-BR usuário', pattern: /\busuários?\b/i },
];

const EN_FORBIDDEN_PATTERNS: readonly { name: string; pattern: RegExp }[] = [
  ...SHARED_FORBIDDEN_PATTERNS,
  { name: 'termo português verificação', pattern: /\bverificação\b/i },
  { name: 'termo português atestação', pattern: /\batestação\b/i },
  { name: 'termo português ficheiro', pattern: /\bficheiros?\b/i },
  { name: 'termo português arquivo', pattern: /\barquivos?\b/i },
  { name: 'termo português raiz de confiança', pattern: /\braiz de confiança\b/i },
];

function LocaleProbe() {
  const { locale, catalog, setLocale } = useLocale();
  return (
    <div>
      <span data-testid="probe-locale">{locale}</span>
      <span data-testid="probe-title">{catalog.app.ovb.title}</span>
      <button type="button" data-testid="switch-en" onClick={() => setLocale('en')}>
        EN
      </button>
      <button type="button" data-testid="switch-pt-pt" onClick={() => setLocale('pt-PT')}>
        PT-PT
      </button>
      <button type="button" data-testid="switch-pt-br" onClick={() => setLocale('pt-BR')}>
        PT-BR
      </button>
    </div>
  );
}

function TitleProbe({ view }: { view: 'ovb' | 'legacy' | 'error' }) {
  const { setLocale } = useLocale();
  useDocumentTitle(view);
  return (
    <div>
      <button type="button" data-testid="title-en" onClick={() => setLocale('en')}>
        EN
      </button>
      <button type="button" data-testid="title-pt-pt" onClick={() => setLocale('pt-PT')}>
        PT-PT
      </button>
    </div>
  );
}

describe('i18n catalogs parity and purity', () => {
  it('mantém paridade estrutural completa entre PT_BR, PT_PT e EN', () => {
    const ptBrShape = collectShape(PT_BR);
    const ptPtShape = collectShape(PT_PT);
    const enShape = collectShape(EN);

    expect(Array.from(ptPtShape.entries())).toEqual(Array.from(ptBrShape.entries()));
    expect(Array.from(enShape.entries())).toEqual(Array.from(ptBrShape.entries()));
  });

  it('não contém entradas vazias em nenhum catálogo', () => {
    for (const [name, catalog] of [
      ['PT_BR', PT_BR],
      ['PT_PT', PT_PT],
      ['EN', EN],
    ] as const) {
      const entries = collectStrings(catalog, name);
      expect(entries.length).toBeGreaterThan(80);
      for (const entry of entries) {
        expect(entry.value.trim(), `${entry.path} não deve estar vazio`).not.toBe('');
      }
    }
  });

  it('cumpre regras de vocabulário e ausência de termos internos em PT_BR', () => {
    for (const entry of collectStrings(PT_BR, 'PT_BR')) {
      for (const rule of PT_BR_FORBIDDEN_PATTERNS) {
        expect(
          rule.pattern.test(entry.value),
          `${entry.path} ("${entry.value}") não pode conter ${rule.name}`,
        ).toBe(false);
      }
    }
  });

  it('cumpre regras de vocabulário e ausência de anglicismos em PT_PT', () => {
    for (const entry of collectStrings(PT_PT, 'PT_PT')) {
      for (const rule of PT_PT_FORBIDDEN_PATTERNS) {
        expect(
          rule.pattern.test(entry.value),
          `${entry.path} ("${entry.value}") não pode conter ${rule.name}`,
        ).toBe(false);
      }
    }
  });

  it('cumpre regras de vocabulário em EN sem strings em português por traduzir', () => {
    for (const entry of collectStrings(EN, 'EN')) {
      for (const rule of EN_FORBIDDEN_PATTERNS) {
        expect(
          rule.pattern.test(entry.value),
          `${entry.path} ("${entry.value}") não pode conter ${rule.name}`,
        ).toBe(false);
      }
    }
  });

  it('mantém todas as 10 chaves de fase OVB e remove jargão WASM/WebAssembly/Web Worker em todos os idiomas', () => {
    const expectedPhaseKeys = [
      'zip_parse',
      'manifest_cbor',
      'mldsa65_signature',
      'bundle_id',
      'file_integrity',
      'wasm_digest',
      'execution_policy',
      'afir_receipts',
      'mmr_consistency',
      'final_verdict',
    ];
    const jargonPatterns = [/\bWASM\b/i, /\bWebAssembly\b/i, /\bWeb Worker\b/i];

    for (const [name, catalog] of [
      ['PT_BR', PT_BR],
      ['PT_PT', PT_PT],
      ['EN', EN],
    ] as const) {
      expect(Object.keys(catalog.app.ovb.phases)).toEqual(expectedPhaseKeys);
      for (const entry of collectStrings(catalog.app.ovb, `${name}.app.ovb`)) {
        for (const pattern of jargonPatterns) {
          expect(
            pattern.test(entry.value),
            `${entry.path} ("${entry.value}") não deve expor jargão interno (${pattern})`,
          ).toBe(false);
        }
      }
    }

    expect(PT_BR.app.ovb.phases.file_integrity).toBe('5. Integridade de arquivos');
    expect(EN.app.ovb.phases.file_integrity).toBe('5. File integrity');
    expect(PT_PT.app.ovb.phases.file_integrity).toBe('5. Integridade de ficheiros');
  });

  it('expõe rótulos tau ACAL e aviso estritamente observacional com paridade entre PT_BR, PT_PT e EN', () => {
    expect(PT_BR.cockpit.acalTau).toEqual({
      CONFIRMADO: 'CONFIRMADO',
      REPORTADO: 'REPORTADO',
      DERIVADO: 'DERIVADO',
      HIPOTESE: 'HIPÓTESE',
      NAO_ENCONTRADO: 'NÃO ENCONTRADO',
    });
    expect(PT_PT.cockpit.acalTau).toEqual(PT_BR.cockpit.acalTau);
    expect(EN.cockpit.acalTau).toEqual({
      CONFIRMADO: 'CONFIRMED',
      REPORTADO: 'REPORTED',
      DERIVADO: 'DERIVED',
      HIPOTESE: 'HYPOTHESIS',
      NAO_ENCONTRADO: 'NOT FOUND',
    });

    for (const catalog of [PT_BR, PT_PT, EN]) {
      expect(catalog.cockpit.observationalOnlyNotice.trim()).not.toBe('');
    }
    expect(PT_BR.cockpit.observationalOnlyNotice).toMatch(/observacional/i);
    expect(PT_BR.cockpit.observationalOnlyNotice).toMatch(/fenomenal/i);
    expect(EN.cockpit.observationalOnlyNotice).toMatch(/observational/i);
    expect(EN.cockpit.observationalOnlyNotice).toMatch(/phenomenal/i);
  });
});

describe('LocaleProvider and useLocale', () => {
  afterEach(() => {
    window.localStorage.removeItem(LOCALE_STORAGE_KEY);
    document.documentElement.lang = DEFAULT_LOCALE;
    document.title = PT_BR.documentTitle;
  });

  it('faz fallback seguro para pt-BR fora de <LocaleProvider> sem lançar', () => {
    const { container } = render(<LocaleProbe />);
    expect(container.querySelector('[data-testid="probe-locale"]')?.textContent).toBe('pt-BR');
    expect(container.querySelector('[data-testid="probe-title"]')?.textContent).toBe(
      PT_BR.app.ovb.title,
    );
  });

  it('inicia em pt-BR por padrão, persiste no localStorage e sincroniza <html lang>', () => {
    const { container } = render(
      <LocaleProvider>
        <LocaleProbe />
      </LocaleProvider>,
    );

    expect(container.querySelector('[data-testid="probe-locale"]')?.textContent).toBe('pt-BR');
    expect(document.documentElement.lang).toBe('pt-BR');
    expect(document.title).toBe(PT_BR.documentTitle);

    const switchEn = container.querySelector<HTMLElement>('[data-testid="switch-en"]');
    expect(switchEn).not.toBeNull();
    if (switchEn) click(switchEn);
    expect(container.querySelector('[data-testid="probe-locale"]')?.textContent).toBe('en');
    expect(container.querySelector('[data-testid="probe-title"]')?.textContent).toBe(
      EN.app.ovb.title,
    );
    expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe('en');
    expect(document.documentElement.lang).toBe('en');
    expect(document.title).toBe(EN.documentTitle);

    const switchPtPt = container.querySelector<HTMLElement>('[data-testid="switch-pt-pt"]');
    expect(switchPtPt).not.toBeNull();
    if (switchPtPt) click(switchPtPt);
    expect(container.querySelector('[data-testid="probe-locale"]')?.textContent).toBe('pt-PT');
    expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe('pt-PT');
    expect(document.documentElement.lang).toBe('pt-PT');
    expect(document.title).toBe(PT_PT.documentTitle);
  });

  it('restaura idioma salvo no localStorage e degrada para pt-BR com valor inválido ou storage bloqueado', () => {
    window.localStorage.setItem(LOCALE_STORAGE_KEY, 'en');
    const restored = render(
      <LocaleProvider>
        <LocaleProbe />
      </LocaleProvider>,
    );
    expect(restored.container.querySelector('[data-testid="probe-locale"]')?.textContent).toBe(
      'en',
    );

    window.localStorage.setItem(LOCALE_STORAGE_KEY, 'fr-FR');
    const invalid = render(
      <LocaleProvider>
        <LocaleProbe />
      </LocaleProvider>,
    );
    expect(invalid.container.querySelector('[data-testid="probe-locale"]')?.textContent).toBe(
      'pt-BR',
    );

    const getItemSpy = vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('SecurityError');
    });
    const setItemSpy = vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('QuotaExceededError');
    });

    try {
      const blocked = render(
        <LocaleProvider>
          <LocaleProbe />
        </LocaleProvider>,
      );
      expect(blocked.container.querySelector('[data-testid="probe-locale"]')?.textContent).toBe(
        'pt-BR',
      );
      const switchEn = blocked.container.querySelector<HTMLElement>('[data-testid="switch-en"]');
      expect(switchEn).not.toBeNull();
      if (switchEn) click(switchEn);
      expect(blocked.container.querySelector('[data-testid="probe-locale"]')?.textContent).toBe(
        'en',
      );
    } finally {
      getItemSpy.mockRestore();
      setItemSpy.mockRestore();
    }
  });

  it('atualiza TopNav, ModeToggle e ThemeToggle em tempo real ao trocar no LocaleSelector e passa axe', async () => {
    const { container } = render(
      <LocaleProvider>
        <TopNav />
        <ModeToggle />
        <ThemeToggle />
      </LocaleProvider>,
    );

    const select = container.querySelector<HTMLSelectElement>('[data-testid="locale-selector"]');
    expect(select).not.toBeNull();
    if (!select) return;
    const options = Array.from(select.querySelectorAll('option'));
    expect(options.map((opt) => [opt.value, opt.getAttribute('lang')])).toEqual(
      SUPPORTED_LOCALES.map((code) => [code, code]),
    );
    expect(select.value).toBe('pt-BR');
    const optionLangs = Array.from(select.querySelectorAll('option')).map((opt) => ({
      value: opt.value,
      lang: opt.getAttribute('lang'),
    }));
    expect(optionLangs).toEqual([
      { value: 'pt-BR', lang: 'pt-BR' },
      { value: 'pt-PT', lang: 'pt-PT' },
      { value: 'en', lang: 'en' },
    ]);
    expect(
      container.querySelector<HTMLInputElement>('[data-testid="topnav-search"]')?.placeholder,
    ).toBe(PT_BR.shell.topNav.searchPlaceholder);

    const switchLocale = (next: SupportedLocale) => {
      act(() => {
        select.value = next;
        select.dispatchEvent(new Event('change', { bubbles: true }));
      });
    };

    switchLocale('pt-PT');
    expect(
      container.querySelector<HTMLInputElement>('[data-testid="topnav-search"]')?.placeholder,
    ).toBe(PT_PT.shell.topNav.searchPlaceholder);
    expect(document.documentElement.lang).toBe('pt-PT');

    switchLocale('en');
    expect(
      container.querySelector<HTMLInputElement>('[data-testid="topnav-search"]')?.placeholder,
    ).toBe(EN.shell.topNav.searchPlaceholder);
    expect(container.querySelector('[data-testid="mode-basic"]')?.textContent).toBe('Basic Mode');
    expect(container.querySelector('[data-testid="theme-dark"]')?.textContent).toBe('Dark');
    expect(document.documentElement.lang).toBe('en');

    const results = await axe.run(container, {
      runOnly: { type: 'rule', values: ['select-name', 'label', 'valid-lang'] },
    });
    expect(results.violations).toEqual([]);
  });

  it('sincroniza document.title via useDocumentTitle ao trocar idioma, modo ou usar fora de LocaleProvider', () => {
    render(<TitleProbe view="ovb" />);
    expect(document.title).toBe(PT_BR.app.documentTitles.ovb);

    const { container } = render(
      <LocaleProvider>
        <TitleProbe view="legacy" />
      </LocaleProvider>,
    );
    expect(document.title).toBe(PT_BR.app.documentTitles.legacy);

    const btnEn = container.querySelector('[data-testid="title-en"]');
    expect(btnEn).not.toBeNull();
    if (btnEn) click(btnEn);
    expect(document.title).toBe(EN.app.documentTitles.legacy);

    const btnPtPt = container.querySelector('[data-testid="title-pt-pt"]');
    expect(btnPtPt).not.toBeNull();
    if (btnPtPt) click(btnPtPt);
    expect(document.title).toBe(PT_PT.app.documentTitles.legacy);
  });
});
