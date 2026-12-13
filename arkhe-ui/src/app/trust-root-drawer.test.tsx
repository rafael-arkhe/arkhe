import { LocaleProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act, useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import { LOCALE_STORAGE_KEY } from '../i18n/types';
import { TrustRootProvider } from './TrustRootProvider';
import {
  DEFAULT_PRESET_ID,
  DEV_LOCAL_PRESET_ID,
  OFFICIAL_RELEASE_TRUST_ROOT_JSON,
  TRUST_ROOT_STORAGE_KEY,
} from './trust-root-store';
import type { TrustRootValidation, VerifyApi } from './verify-adapter';

const { mockValidateTrustRoot, mockVerifyAttestation, mockVerifyOvbBundle } = vi.hoisted(() => ({
  mockValidateTrustRoot: vi.fn(async (trustRootJson: string): Promise<TrustRootValidation> => {
    try {
      const parsed: unknown = JSON.parse(trustRootJson);
      if (!Array.isArray(parsed)) {
        return {
          ok: false,
          keyCount: 0,
          fingerprints: [],
          error: 'trust root inválido: esperado array JSON de chaves hex Ed25519',
        };
      }
      const fingerprints: string[] = [];
      for (const item of parsed) {
        if (typeof item !== 'string' || !/^([0-9a-fA-F]{64}|[0-9a-fA-F]{3904})$/.test(item)) {
          return {
            ok: false,
            keyCount: 0,
            fingerprints: [],
            error:
              'trust root inválido: chave deve ter 64 caracteres hexadecimais (Ed25519) ou 3904 caracteres hexadecimais (ML-DSA-65)',
          };
        }
        fingerprints.push(`${item.slice(0, 4)}…${item.slice(-4)}`);
      }
      return {
        ok: true,
        keyCount: fingerprints.length,
        fingerprints,
        error: null,
      };
    } catch {
      return {
        ok: false,
        keyCount: 0,
        fingerprints: [],
        error: 'trust root inválido: JSON malformado',
      };
    }
  }),
  mockVerifyAttestation: vi.fn(async () => ({
    ok: true,
    sha256: true,
    signature: true,
    inclusion: true,
    quorum: true,
    error: null,
  })),
  mockVerifyOvbBundle: vi.fn(async () => ({
    ok: true,
    passedPhases: 10,
    totalPhases: 10,
    passedChecks: 44,
    totalChecks: 44,
    phases: [],
    metadata: {
      formatVersion: 2,
      bundleId: 'a'.repeat(64),
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: 'b'.repeat(64),
      computedMmrRoot: 'b'.repeat(64),
      wasmDigest: null,
      policyDigest: null,
      receiptCount: 12,
      archiveBytes: 2048,
    },
    receipts: [],
    error: null,
  })),
}));

vi.mock('./verify-adapter', () => ({
  loadVerify: vi.fn(
    async (): Promise<VerifyApi> => ({
      verifyAttestation: mockVerifyAttestation,
      validateTrustRoot: mockValidateTrustRoot,
      verifyOvbBundle: mockVerifyOvbBundle,
      tamperOvbReceiptByte: async (bytes: Uint8Array) => bytes,
      dispose: () => undefined,
    }),
  ),
}));

import { App } from './App';
import { TrustRootDrawer } from './TrustRootDrawer';

function createMemoryStorage(initial: Record<string, string> = {}): Storage {
  const map = new Map<string, string>(Object.entries(initial));
  return {
    get length() {
      return map.size;
    },
    clear() {
      map.clear();
    },
    getItem(key: string) {
      return map.get(key) ?? null;
    },
    key(index: number) {
      return Array.from(map.keys())[index] ?? null;
    },
    removeItem(key: string) {
      map.delete(key);
    },
    setItem(key: string, value: string) {
      map.set(key, value);
    },
  };
}

function setInputValue(el: HTMLInputElement | HTMLTextAreaElement, value: string): void {
  const proto =
    el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
  act(() => {
    setter?.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

async function waitForCondition(predicate: () => boolean, timeoutMs = 3000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await act(async () => {
      await new Promise((r) => setTimeout(r, 15));
    });
  }
  throw new Error('Timed out waiting for condition');
}

const VALID_CUSTOM_KEY_1 = '1'.repeat(64);
const VALID_CUSTOM_KEY_2 = '2'.repeat(64);
const VALID_CUSTOM_JSON = JSON.stringify([VALID_CUSTOM_KEY_1, VALID_CUSTOM_KEY_2]);

describe('TrustRootProvider e TrustRootDrawer', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
  });

  afterEach(() => {
    cleanupAll();
    window.localStorage.clear();
  });

  it('abre o painel pela pill do cabeçalho e pelo botão Gerenciar perfis do formulário legado, atualizando seleção e localStorage', async () => {
    const storage = createMemoryStorage();
    const { container } = render(
      <LocaleProvider>
        <TrustRootProvider storage={storage}>
          <App />
        </TrustRootProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () =>
        container
          .querySelector('[data-testid="wasm-status-badge"]')
          ?.textContent?.includes('pronto') ?? false,
    );

    // No modo .ovb, a pill exibe o perfil oficial padrão
    const topbarTrigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-topbar-trigger"]',
    );
    expect(topbarTrigger).not.toBeNull();
    expect(topbarTrigger?.textContent).toContain(PT_BR.trustRoots.presets.officialName);

    // Clicar na pill abre o painel com aviso de escopo .ovb
    click(topbarTrigger as HTMLElement);
    const drawer = container.querySelector('[data-testid="trust-root-drawer"]');
    expect(drawer).not.toBeNull();
    expect(drawer?.getAttribute('role')).toBe('dialog');
    expect(drawer?.getAttribute('aria-modal')).toBe('true');
    expect(container.querySelector('[data-testid="trust-root-ovb-scope-note"]')).not.toBeNull();

    // Selecionar o preset de desenvolvimento local persiste no storage
    const useDevLocal = container.querySelector<HTMLElement>(
      `[data-testid="trust-root-use-${DEV_LOCAL_PRESET_ID}"]`,
    );
    expect(useDevLocal).not.toBeNull();
    click(useDevLocal as HTMLElement);

    expect(topbarTrigger?.textContent).toContain(PT_BR.trustRoots.presets.devLocalName);
    const persisted = JSON.parse(storage.getItem(TRUST_ROOT_STORAGE_KEY) ?? '{}') as {
      activeProfileId?: string;
    };
    expect(persisted.activeProfileId).toBe(DEV_LOCAL_PRESET_ID);

    // Predefinições integradas permanecem somente leitura (sem editar/renomear/excluir)
    const officialCard = container.querySelector(
      `[data-testid="trust-root-preset-${DEFAULT_PRESET_ID}"]`,
    );
    expect(officialCard?.querySelector('[data-testid^="trust-root-edit-"]')).toBeNull();
    expect(officialCard?.querySelector('[data-testid^="trust-root-rename-"]')).toBeNull();
    expect(officialCard?.querySelector('[data-testid^="trust-root-delete-"]')).toBeNull();

    // Fechar com Escape restaura o foco para a pill do cabeçalho
    act(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(document.activeElement).toBe(topbarTrigger);

    // Alternar para o modo legado exibe a barra de resumo sem Textarea de raiz de confiança
    const toggleLegacy = container.querySelector<HTMLElement>('[data-testid="toggle-legacy-mode"]');
    click(toggleLegacy as HTMLElement);

    await waitForCondition(() =>
      (
        container.querySelector('[data-testid="legacy-trust-root-value"]')?.textContent ?? ''
      ).includes('3 chaves Ed25519 válidas'),
    );
    expect(
      container.querySelector('[data-testid="legacy-trust-root-value"]')?.textContent,
    ).toContain(PT_BR.trustRoots.presets.devLocalName);
    // Apenas o textarea da atestação deve existir no formulário legado
    expect(container.querySelectorAll('form textarea').length).toBe(1);

    // Abrir pelo botão "Gerenciar perfis" e fechar pelo backdrop restaura foco ao botão
    const manageBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="manage-trust-roots-btn"]',
    );
    expect(manageBtn).not.toBeNull();
    click(manageBtn as HTMLElement);
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).not.toBeNull();
    // No modo legado, o aviso de escopo .ovb não deve aparecer
    expect(container.querySelector('[data-testid="trust-root-ovb-scope-note"]')).toBeNull();

    const backdrop = container.querySelector<HTMLElement>(
      '[data-testid="trust-root-drawer-backdrop"]',
    );
    click(backdrop as HTMLElement);
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(document.activeElement).toBe(manageBtn);
  });

  it('suporta ciclo completo de perfis personalizados (criar, validar erro WASM, editar, renomear, exportar, importar e excluir)', async () => {
    const storage = createMemoryStorage();
    const createObjectURLSpy = vi
      .spyOn(URL, 'createObjectURL')
      .mockReturnValue('blob:trust-root-export');
    const revokeObjectURLSpy = vi.spyOn(URL, 'revokeObjectURL').mockImplementation(() => undefined);

    try {
      const { container } = render(
        <LocaleProvider>
          <TrustRootProvider storage={storage}>
            <App />
          </TrustRootProvider>
        </LocaleProvider>,
      );

      await waitForCondition(
        () =>
          container
            .querySelector('[data-testid="wasm-status-badge"]')
            ?.textContent?.includes('pronto') ?? false,
      );

      click(container.querySelector('[data-testid="trust-root-topbar-trigger"]') as HTMLElement);
      click(container.querySelector('[data-testid="trust-root-new-btn"]') as HTMLElement);

      const nameInput = container.querySelector<HTMLInputElement>(
        '[data-testid="trust-root-editor-name"]',
      );
      const jsonInput = container.querySelector<HTMLTextAreaElement>(
        '[data-testid="trust-root-editor-json"]',
      );
      const saveBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="trust-root-editor-save"]',
      );

      expect(nameInput).not.toBeNull();
      expect(jsonInput).not.toBeNull();
      expect(saveBtn).not.toBeNull();

      // JSON inválido exibe erro de validação WASM antes de salvar/verificar
      setInputValue(nameInput as HTMLInputElement, 'Equipe Auditoria');
      setInputValue(jsonInput as HTMLTextAreaElement, '["chave-invalida"]');

      await waitForCondition(
        () => container.querySelector('[data-testid="trust-root-editor-error"]') !== null,
      );
      expect(
        container.querySelector('[data-testid="trust-root-editor-error"]')?.textContent,
      ).toContain('64 caracteres hexadecimais');
      expect(saveBtn?.disabled).toBe(true);

      // JSON válido exibe contagem de chaves e impressões digitais truncadas
      setInputValue(jsonInput as HTMLTextAreaElement, VALID_CUSTOM_JSON);
      await waitForCondition(
        () => container.querySelector('[data-testid="trust-root-editor-valid"]') !== null,
      );
      expect(
        container.querySelector('[data-testid="trust-root-editor-valid"]')?.textContent,
      ).toContain('1111…1111 · 2222…2222');
      expect(saveBtn?.disabled).toBe(false);

      // Salvar e ativar perfil
      click(saveBtn as HTMLElement);
      expect(container.querySelector('[data-testid="trust-root-editor"]')).toBeNull();
      expect(
        container.querySelector('[data-testid="trust-root-topbar-trigger"]')?.textContent,
      ).toContain('Equipe Auditoria');

      // Encontrar o cartão criado
      const customCard = container.querySelector<HTMLElement>(
        '[data-testid^="trust-root-custom-custom-"]',
      );
      expect(customCard).not.toBeNull();
      const customId = (customCard?.getAttribute('data-testid') ?? '').replace(
        'trust-root-custom-',
        '',
      );

      // Renomear
      click(
        container.querySelector(`[data-testid="trust-root-rename-${customId}"]`) as HTMLElement,
      );
      const renameInput = container.querySelector<HTMLInputElement>(
        `[data-testid="trust-root-rename-input-${customId}"]`,
      );
      setInputValue(renameInput as HTMLInputElement, 'Auditoria Externa');
      click(
        container.querySelector(
          `[data-testid="trust-root-rename-save-${customId}"]`,
        ) as HTMLElement,
      );
      expect(
        container.querySelector('[data-testid="trust-root-topbar-trigger"]')?.textContent,
      ).toContain('Auditoria Externa');

      // Editar JSON
      click(container.querySelector(`[data-testid="trust-root-edit-${customId}"]`) as HTMLElement);
      const editJsonInput = container.querySelector<HTMLTextAreaElement>(
        '[data-testid="trust-root-editor-json"]',
      );
      const singleKeyJson = JSON.stringify([VALID_CUSTOM_KEY_1]);
      setInputValue(editJsonInput as HTMLTextAreaElement, singleKeyJson);
      await waitForCondition(
        () =>
          container
            .querySelector('[data-testid="trust-root-editor-valid"]')
            ?.textContent?.includes('1 chave Ed25519') ?? false,
      );
      click(container.querySelector('[data-testid="trust-root-editor-save"]') as HTMLElement);
      expect(container.querySelector('[data-testid="trust-root-editor"]')).toBeNull();

      // Exportar .json localmente
      click(
        container.querySelector(`[data-testid="trust-root-export-${customId}"]`) as HTMLElement,
      );
      expect(createObjectURLSpy).toHaveBeenCalledTimes(1);
      expect(revokeObjectURLSpy).toHaveBeenCalledWith('blob:trust-root-export');

      // Importar .json
      const importInput = container.querySelector<HTMLInputElement>(
        '[data-testid="trust-root-import-input"]',
      );
      expect(importInput).not.toBeNull();
      const importFile = new File([VALID_CUSTOM_JSON], 'parceiro-homologacao.json', {
        type: 'application/json',
      });
      act(() => {
        Object.defineProperty(importInput, 'files', {
          value: [importFile],
          configurable: true,
        });
        importInput?.dispatchEvent(new Event('change', { bubbles: true }));
      });

      await waitForCondition(
        () =>
          container.querySelector<HTMLInputElement>('[data-testid="trust-root-editor-name"]')
            ?.value === 'parceiro-homologacao',
      );
      await waitForCondition(
        () => container.querySelector('[data-testid="trust-root-editor-valid"]') !== null,
      );
      click(container.querySelector('[data-testid="trust-root-editor-save"]') as HTMLElement);
      expect(
        container.querySelector('[data-testid="trust-root-topbar-trigger"]')?.textContent,
      ).toContain('parceiro-homologacao');

      // Excluir o perfil ativo restaura o perfil oficial padrão
      const importedCard = Array.from(
        container.querySelectorAll<HTMLElement>('[data-testid^="trust-root-custom-custom-"]'),
      ).find((el) => el.textContent?.includes('parceiro-homologacao'));
      expect(importedCard).not.toBeNull();
      const importedId = (importedCard?.getAttribute('data-testid') ?? '').replace(
        'trust-root-custom-',
        '',
      );
      click(
        container.querySelector(`[data-testid="trust-root-delete-${importedId}"]`) as HTMLElement,
      );
      expect(
        container.querySelector('[data-testid="trust-root-topbar-trigger"]')?.textContent,
      ).toContain(PT_BR.trustRoots.presets.officialName);
    } finally {
      createObjectURLSpy.mockRestore();
      revokeObjectURLSpy.mockRestore();
    }
  });

  it('exibe avisos de localStorage indisponível tanto no painel quanto na barra de resumo do formulário legado', async () => {
    const { container } = render(
      <LocaleProvider>
        <TrustRootProvider storage={null}>
          <App />
        </TrustRootProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () =>
        container
          .querySelector('[data-testid="wasm-status-badge"]')
          ?.textContent?.includes('pronto') ?? false,
    );

    // Alterna para o modo legado e verifica o aviso na barra de resumo
    click(container.querySelector('[data-testid="toggle-legacy-mode"]') as HTMLElement);
    const legacyNotice = container.querySelector('[data-testid="legacy-trust-root-notice"]');
    expect(legacyNotice).not.toBeNull();
    expect(legacyNotice?.textContent).toContain(PT_BR.trustRoots.notices.storageUnavailable);

    // Abre o painel e verifica o aviso no banner do painel
    click(container.querySelector('[data-testid="manage-trust-roots-btn"]') as HTMLElement);
    const drawerNotice = container.querySelector('[data-testid="trust-root-drawer-notice"]');
    expect(drawerNotice).not.toBeNull();
    expect(drawerNotice?.textContent).toContain(PT_BR.trustRoots.notices.storageUnavailable);
  });

  it('prende o foco por teclado (Tab/Shift+Tab) dentro do diálogo, passa no axe e suporta pt-BR, pt-PT e en', async () => {
    for (const [locale, expectedCatalog] of [
      ['pt-BR', PT_BR],
      ['pt-PT', PT_PT],
      ['en', EN],
    ] as const) {
      cleanupAll();
      window.localStorage.setItem(LOCALE_STORAGE_KEY, locale);
      const storage = createMemoryStorage();

      const { container } = render(
        <LocaleProvider>
          <TrustRootProvider storage={storage}>
            <App />
          </TrustRootProvider>
        </LocaleProvider>,
      );

      await waitForCondition(
        () =>
          container
            .querySelector('[data-testid="wasm-status-badge"]')
            ?.textContent?.includes(expectedCatalog.app.ovb.wasmReady) ?? false,
      );

      const trigger = container.querySelector<HTMLButtonElement>(
        '[data-testid="trust-root-topbar-trigger"]',
      );
      expect(trigger).not.toBeNull();
      expect(trigger?.textContent).toBe(
        expectedCatalog.trustRoots.topbar.pillLabel(
          expectedCatalog.trustRoots.presets.officialName,
        ),
      );

      click(trigger as HTMLElement);
      const drawer = container.querySelector<HTMLElement>('[data-testid="trust-root-drawer"]');
      expect(drawer).not.toBeNull();
      expect(drawer?.textContent).toContain(expectedCatalog.trustRoots.drawer.title);
      expect(drawer?.textContent).toContain(expectedCatalog.trustRoots.drawer.builtInSectionTitle);
      expect(drawer?.textContent).toContain(expectedCatalog.trustRoots.drawer.customSectionTitle);

      // Foco inicial dentro do diálogo (botão fechar)
      const closeBtn = container.querySelector<HTMLButtonElement>(
        '[data-testid="trust-root-drawer-close"]',
      );
      expect(document.activeElement).toBe(closeBtn);

      // Shift+Tab no primeiro elemento cicla para o último elemento focável do diálogo
      act(() => {
        document.dispatchEvent(
          new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true }),
        );
      });
      expect(drawer?.contains(document.activeElement)).toBe(true);
      expect(document.activeElement).not.toBe(closeBtn);

      // Tab no último elemento cicla de volta para o primeiro (botão fechar)
      act(() => {
        document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', bubbles: true }));
      });
      expect(document.activeElement).toBe(closeBtn);

      // Auditoria axe no diálogo aberto
      const results = await axe.run(drawer as HTMLElement, {
        runOnly: {
          type: 'rule',
          values: ['aria-dialog-name', 'button-name', 'label', 'aria-valid-attr-value'],
        },
      });
      expect(results.violations).toEqual([]);
    }
  });
});

describe('TrustRootDrawer form error ARIA associations', () => {
  it('links profile name input and JSON textarea to visible role="alert" error IDs via aria-invalid and aria-describedby', async () => {
    const verifyApi: VerifyApi = {
      verifyAttestation: mockVerifyAttestation,
      validateTrustRoot: mockValidateTrustRoot,
      verifyOvbBundle: mockVerifyOvbBundle,
      tamperOvbReceiptByte: async (bytes: Uint8Array) => bytes,
      dispose: () => undefined,
    };

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <TrustRootProvider>
          <TrustRootDrawer
            open
            mode="web"
            verifyApi={verifyApi}
            validations={{}}
            onEnsureValidated={vi.fn()}
            onClose={vi.fn()}
            restoreFocus={false}
          />
        </TrustRootProvider>
      </LocaleProvider>,
    );

    const createBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-new-btn"]',
    );
    expect(createBtn).not.toBeNull();
    click(createBtn as HTMLElement);

    const nameInput = container.querySelector<HTMLInputElement>(
      '[data-testid="trust-root-editor-name"]',
    );
    const jsonTextarea = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-editor-json"]',
    );
    expect(nameInput).not.toBeNull();
    expect(jsonTextarea).not.toBeNull();
    if (!nameInput || !jsonTextarea) return;

    // 1) Invalid JSON triggers aria-invalid and aria-describedby on JSON textarea
    const textareaSetter = Object.getOwnPropertyDescriptor(
      HTMLTextAreaElement.prototype,
      'value',
    )?.set;
    act(() => {
      textareaSetter?.call(jsonTextarea, '{bad-json');
      jsonTextarea.dispatchEvent(new Event('input', { bubbles: true }));
      jsonTextarea.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await waitForCondition(
      () => container.querySelector('[data-testid="trust-root-editor-error"]') !== null,
    );

    const jsonErrorEl = container.querySelector<HTMLElement>(
      '[data-testid="trust-root-editor-error"]',
    );
    expect(jsonErrorEl).not.toBeNull();
    expect(jsonErrorEl?.getAttribute('role')).toBe('alert');
    expect(jsonErrorEl?.id).toBe(`${jsonTextarea.id}-error`);
    expect(jsonTextarea.getAttribute('aria-invalid')).toBe('true');
    expect(jsonTextarea.getAttribute('aria-describedby')).toBe(jsonErrorEl?.id);

    // 2) Valid JSON clears JSON error, and submitting with empty name links editorNameError
    const validKeyJson = `["${'a'.repeat(64)}"]`;
    act(() => {
      textareaSetter?.call(jsonTextarea, validKeyJson);
      jsonTextarea.dispatchEvent(new Event('input', { bubbles: true }));
      jsonTextarea.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await waitForCondition(
      () => container.querySelector('[data-testid="trust-root-editor-valid"]') !== null,
    );

    expect(jsonTextarea.getAttribute('aria-invalid')).toBeNull();
    expect(jsonTextarea.getAttribute('aria-describedby')).toBeNull();

    const editorForm = container.querySelector<HTMLFormElement>(
      '[data-testid="trust-root-editor"]',
    );
    expect(editorForm).not.toBeNull();
    if (!editorForm) return;
    act(() => {
      editorForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });

    const nameErrorId = `${nameInput.id}-error`;
    const nameErrorEl = container.querySelector<HTMLElement>(`#${CSS.escape(nameErrorId)}`);
    expect(nameErrorEl).not.toBeNull();
    expect(nameErrorEl?.getAttribute('role')).toBe('alert');
    expect(nameInput.getAttribute('aria-invalid')).toBe('true');
    expect(nameInput.getAttribute('aria-describedby')).toBe(nameErrorId);
  });
});

describe('TrustRootDrawer hidden file input focus exclusion', () => {
  it('excludes the hidden JSON import input from the keyboard tab order and passes axe-core', async () => {
    const returnFocusRef = { current: null };
    const { container } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <TrustRootProvider>
          <TrustRootDrawer
            open={true}
            mode="ovb"
            verifyApi={null}
            validations={{}}
            onEnsureValidated={vi.fn()}
            onClose={vi.fn()}
            returnFocusRef={returnFocusRef}
          />
        </TrustRootProvider>
      </LocaleProvider>,
    );

    const fileInput = container.querySelector<HTMLInputElement>(
      '[data-testid="trust-root-import-input"]',
    );
    expect(fileInput).not.toBeNull();
    expect(fileInput?.tabIndex).toBe(-1);
    expect(fileInput?.getAttribute('aria-hidden')).toBe('true');
    expect(fileInput?.className).toContain('hidden');

    const results = await axe.run(container, {
      runOnly: {
        type: 'tag',
        values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'],
      },
    });
    expect(results.violations).toEqual([]);
  });
});

describe('OVB untrusted signer banner and topbar trust root triggers', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
  });

  afterEach(() => {
    cleanupAll();
    window.localStorage.clear();
  });

  it('opens TrustRootDrawer from topbar and untrusted signer banner, re-verifies on profile switch, and restores focus to topbarTriggerRef after banner unmounts', async () => {
    mockVerifyOvbBundle.mockImplementation(async (_bytes: Uint8Array, trustRootJson?: string) => {
      const authorized = trustRootJson === OFFICIAL_RELEASE_TRUST_ROOT_JSON;
      return {
        ok: authorized,
        verdictKind: authorized ? 'verified' : 'untrusted_signer',
        passedPhases: authorized ? 10 : 8,
        totalPhases: 10,
        passedChecks: authorized ? 45 : 42,
        totalChecks: 45,
        phases: [],
        metadata: {
          formatVersion: 2,
          bundleId: 'a'.repeat(64),
          algorithm: 'ML-DSA-65 / BLAKE3',
          mmrRoot: 'b'.repeat(64),
          computedMmrRoot: 'b'.repeat(64),
          wasmDigest: null,
          policyDigest: null,
          receiptCount: 12,
          archiveBytes: 2048,
        },
        receipts: [],
        error: authorized ? null : 'untrusted signer',
      };
    });

    const storage = createMemoryStorage();
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <TrustRootProvider storage={storage}>
          <App />
        </TrustRootProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () =>
        container
          .querySelector('[data-testid="ovb-overall-verdict"]')
          ?.getAttribute('data-verdict-kind') === 'verified',
    );

    const topbarTrigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-topbar-trigger"]',
    );
    expect(topbarTrigger).not.toBeNull();
    expect(topbarTrigger?.getAttribute('aria-haspopup')).toBe('dialog');
    expect(topbarTrigger?.getAttribute('aria-expanded')).toBe('false');

    // Open drawer from topbar pill and switch to dev-local (untrusted for this bundle)
    click(topbarTrigger as HTMLElement);
    expect(topbarTrigger?.getAttribute('aria-expanded')).toBe('true');
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).not.toBeNull();

    const useDevLocal = container.querySelector<HTMLButtonElement>(
      `[data-testid="trust-root-use-${DEV_LOCAL_PRESET_ID}"]`,
    );
    expect(useDevLocal).not.toBeNull();
    click(useDevLocal as HTMLElement);

    await waitForCondition(
      () =>
        container
          .querySelector('[data-testid="ovb-overall-verdict"]')
          ?.getAttribute('data-verdict-kind') === 'untrusted_signer',
    );
    expect(container.querySelector('[data-testid="ovb-untrusted-signer-warning"]')).not.toBeNull();

    // Close drawer via Escape -> focus returns to topbar trigger
    act(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(topbarTrigger?.getAttribute('aria-expanded')).toBe('false');
    expect(document.activeElement).toBe(topbarTrigger);

    // Open drawer via the inline button inside the untrusted signer warning banner
    const bannerBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-untrusted-manage-trust-roots-btn"]',
    );
    expect(bannerBtn).not.toBeNull();
    expect(bannerBtn?.textContent).toBe(EN.trustRoots.summaryBar.manageButton);
    click(bannerBtn as HTMLElement);
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).not.toBeNull();
    expect(topbarTrigger?.getAttribute('aria-expanded')).toBe('true');

    // Select official profile -> re-verifies bundle and unmounts the warning banner
    const useOfficial = container.querySelector<HTMLButtonElement>(
      `[data-testid="trust-root-use-${DEFAULT_PRESET_ID}"]`,
    );
    expect(useOfficial).not.toBeNull();
    click(useOfficial as HTMLElement);

    await waitForCondition(
      () =>
        container
          .querySelector('[data-testid="ovb-overall-verdict"]')
          ?.getAttribute('data-verdict-kind') === 'verified',
    );
    expect(container.querySelector('[data-testid="ovb-untrusted-signer-warning"]')).toBeNull();

    // Closing drawer after the banner unmounted still restores focus safely to topbarTriggerRef
    const closeBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-drawer-close"]',
    );
    expect(closeBtn).not.toBeNull();
    click(closeBtn as HTMLElement);
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(topbarTrigger?.getAttribute('aria-expanded')).toBe('false');
    expect(document.activeElement).toBe(topbarTrigger);
  });
});

function ControlledTrustRootDrawer({
  verifyApi,
  onRegisterClose,
}: {
  verifyApi: VerifyApi;
  onRegisterClose: (close: () => void) => void;
}) {
  const [isOpen, setIsOpen] = useState(true);
  const returnFocusRef = { current: null };
  onRegisterClose(() => setIsOpen(false));
  return (
    <TrustRootDrawer
      open={isOpen}
      mode="ovb"
      verifyApi={verifyApi}
      validations={{}}
      onEnsureValidated={vi.fn()}
      onClose={() => setIsOpen(false)}
      returnFocusRef={returnFocusRef}
      restoreFocus={false}
    />
  );
}

describe('TrustRootDrawer debounce, AbortSignal cancellation, caching, and concurrency cap', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    Object.defineProperty(globalThis, 'unsubscribeLifecycle', {
      value: null,
      writable: true,
      configurable: true,
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    cleanupAll();
    window.localStorage.clear();
  });

  it('debounces K rapid keystrokes into one validateTrustRoot call after 250ms, aborts superseded calls on new input or drawer close, and ignores AbortError', async () => {
    vi.useFakeTimers();

    const signals: AbortSignal[] = [];
    const pending: Array<{
      resolve: (val: TrustRootValidation) => void;
      reject: (err: unknown) => void;
    }> = [];

    const validateSpy = vi.fn(
      (_json: string, options?: { signal?: AbortSignal }): Promise<TrustRootValidation> => {
        const signal = options?.signal;
        if (signal) signals.push(signal);
        return new Promise<TrustRootValidation>((resolve, reject) => {
          pending.push({ resolve, reject });
          signal?.addEventListener(
            'abort',
            () => {
              const err = new Error('aborted');
              err.name = 'AbortError';
              reject(err);
            },
            { once: true },
          );
        });
      },
    );

    const verifyApi: VerifyApi = {
      verifyAttestation: mockVerifyAttestation,
      validateTrustRoot: validateSpy,
      verifyOvbBundle: mockVerifyOvbBundle,
      tamperOvbReceiptByte: async (bytes: Uint8Array) => bytes,
      dispose: () => undefined,
    };

    let closeDrawer: () => void = () => undefined;
    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <TrustRootProvider>
          <ControlledTrustRootDrawer
            verifyApi={verifyApi}
            onRegisterClose={(fn) => {
              closeDrawer = fn;
            }}
          />
        </TrustRootProvider>
      </LocaleProvider>,
    );

    click(container.querySelector('[data-testid="trust-root-new-btn"]') as HTMLElement);
    const jsonInput = container.querySelector<HTMLTextAreaElement>(
      '[data-testid="trust-root-editor-json"]',
    );
    expect(jsonInput).not.toBeNull();

    // Type K=8 rapid characters within 250ms intervals
    for (let i = 1; i <= 8; i++) {
      setInputValue(jsonInput as HTMLTextAreaElement, `["${'a'.repeat(i)}"]`);
      await act(async () => {
        vi.advanceTimersByTime(40);
      });
    }

    // Zero calls dispatched during the rapid burst
    expect(validateSpy).toHaveBeenCalledTimes(0);

    // Wait 250ms -> exactly one call dispatched with AbortSignal
    await act(async () => {
      vi.advanceTimersByTime(250);
      await Promise.resolve();
    });
    expect(validateSpy).toHaveBeenCalledTimes(1);
    expect(validateSpy).toHaveBeenLastCalledWith(
      `["${'a'.repeat(8)}"]`,
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );
    expect(signals[0]?.aborted).toBe(false);

    // New input arrives while call #1 is in-flight -> aborts call #1 and does not flash AbortError
    setInputValue(jsonInput as HTMLTextAreaElement, VALID_CUSTOM_JSON);
    expect(signals[0]?.aborted).toBe(true);
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(container.querySelector('[data-testid="trust-root-editor-error"]')).toBeNull();

    // Wait 250ms -> call #2 dispatches
    await act(async () => {
      vi.advanceTimersByTime(250);
      await Promise.resolve();
    });
    expect(validateSpy).toHaveBeenCalledTimes(2);
    expect(signals[1]?.aborted).toBe(false);

    // Closing the drawer while call #2 is in-flight aborts it immediately
    act(() => {
      closeDrawer();
    });
    expect(signals[1]?.aborted).toBe(true);
  });

  it('reopening TrustRootDrawer with unchanged profiles triggers zero additional validateTrustRoot calls', async () => {
    const storage = createMemoryStorage({
      [TRUST_ROOT_STORAGE_KEY]: JSON.stringify({
        version: 1,
        activeProfileId: DEFAULT_PRESET_ID,
        customProfiles: [
          {
            id: 'custom-cache-1',
            name: 'Cached Profile 1',
            description: '',
            trustRootJson: VALID_CUSTOM_JSON,
            builtIn: false,
            createdAt: '2026-01-01T00:00:00.000Z',
          },
        ],
      }),
    });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <TrustRootProvider storage={storage}>
          <App />
        </TrustRootProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () =>
        container
          .querySelector('[data-testid="wasm-status-badge"]')
          ?.textContent?.includes('ready') ?? false,
    );

    const trigger = container.querySelector<HTMLElement>(
      '[data-testid="trust-root-topbar-trigger"]',
    );
    expect(trigger).not.toBeNull();

    // Open #1 validates 2 built-in presets + 1 custom profile = 3 calls
    click(trigger as HTMLElement);
    await waitForCondition(() => mockValidateTrustRoot.mock.calls.length === 3);
    const callsAfterFirstOpen = mockValidateTrustRoot.mock.calls.length;

    // Close and reopen twice -> 0 additional validateTrustRoot calls
    click(container.querySelector('[data-testid="trust-root-drawer-close"]') as HTMLElement);
    click(trigger as HTMLElement);
    click(container.querySelector('[data-testid="trust-root-drawer-close"]') as HTMLElement);
    click(trigger as HTMLElement);

    await act(async () => {
      await new Promise((r) => setTimeout(r, 50));
    });
    expect(mockValidateTrustRoot.mock.calls.length).toBe(callsAfterFirstOpen);
  });

  it('caps concurrent validateTrustRoot calls at 2 when opening TrustRootDrawer with 8 uncached profiles', async () => {
    let activeCalls = 0;
    let peakActiveCalls = 0;
    const resolvers: Array<() => void> = [];

    mockValidateTrustRoot.mockImplementation((trustRootJson: string) => {
      activeCalls += 1;
      peakActiveCalls = Math.max(peakActiveCalls, activeCalls);
      return new Promise<TrustRootValidation>((resolve) => {
        resolvers.push(() => {
          activeCalls -= 1;
          resolve({
            ok: true,
            keyCount: 1,
            fingerprints: [trustRootJson.slice(2, 10)],
            error: null,
          });
        });
      });
    });

    const sixCustomProfiles = Array.from({ length: 6 }, (_, idx) => ({
      id: `custom-conc-${idx + 1}`,
      name: `Custom ${idx + 1}`,
      description: '',
      trustRootJson: JSON.stringify([`${(idx + 3).toString(16).repeat(64)}`]),
      builtIn: false,
      createdAt: '2026-01-01T00:00:00.000Z',
    }));

    const storage = createMemoryStorage({
      [TRUST_ROOT_STORAGE_KEY]: JSON.stringify({
        version: 1,
        activeProfileId: DEFAULT_PRESET_ID,
        customProfiles: sixCustomProfiles,
      }),
    });

    const { container } = render(
      <LocaleProvider defaultLocale="en">
        <TrustRootProvider storage={storage}>
          <App />
        </TrustRootProvider>
      </LocaleProvider>,
    );

    await waitForCondition(
      () =>
        container
          .querySelector('[data-testid="wasm-status-badge"]')
          ?.textContent?.includes('ready') ?? false,
    );

    // Open drawer with 8 uncached profiles (2 presets + 6 custom)
    click(container.querySelector('[data-testid="trust-root-topbar-trigger"]') as HTMLElement);

    // At most 2 active calls immediately
    expect(mockValidateTrustRoot).toHaveBeenCalledTimes(2);
    expect(activeCalls).toBe(2);
    expect(peakActiveCalls).toBe(2);

    // Drain all 8 one-by-one, verifying concurrency never exceeds 2
    while (resolvers.length > 0) {
      const nextResolve = resolvers.shift();
      await act(async () => {
        nextResolve?.();
        await Promise.resolve();
        await Promise.resolve();
      });
      expect(activeCalls).toBeLessThanOrEqual(2);
    }

    expect(mockValidateTrustRoot).toHaveBeenCalledTimes(8);
    expect(peakActiveCalls).toBe(2);
    expect(activeCalls).toBe(0);
  });
});
