import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { InspectionResult } from '../src/app/gguf-adapter';
import type { UpdateCheck } from '../src/app/updater-adapter';
import type { AttestationReport, TrustRootValidation, VerifyApi } from '../src/app/verify-adapter';
import { cleanupAll, click, render } from './render';

const verifyState = vi.hoisted(() => ({
  verifyAttestation: vi.fn<(a: string, t: string) => AttestationReport>(),
  validateTrustRoot:
    vi.fn<
      (
        t: string,
        options?: { signal?: AbortSignal },
      ) => TrustRootValidation | Promise<TrustRootValidation>
    >(),
  loadVerify: vi.fn<() => Promise<VerifyApi>>(),
}));

vi.mock('../src/app/verify-adapter', () => ({
  loadVerify: () => verifyState.loadVerify(),
}));

vi.mock('../src/app/gguf-adapter', () => ({
  nativeInspectionAvailable: () => false,
  inspectGgufModel: vi.fn<() => Promise<InspectionResult>>(),
}));

vi.mock('../src/app/updater-adapter', () => ({
  updaterRuntimeAvailable: () => false,
  checkForUpdate: vi.fn<() => Promise<UpdateCheck>>(),
}));

import { DesktopApp } from '../src/app/DesktopApp';
import {
  VALID_SAMPLE_ATTESTATION_JSON,
  VALID_SAMPLE_TRUST_ROOT_JSON,
} from '../src/app/sample-fixtures';
import {
  DEFAULT_PRESET_ID,
  DEV_LOCAL_PRESET_ID,
  OFFICIAL_RELEASE_TRUST_ROOT_JSON,
  TRUST_ROOT_STORAGE_KEY,
} from '../src/app/trust-root-store';

function realisticMockValidate(trustRootJson: string): TrustRootValidation {
  try {
    const parsed: unknown = JSON.parse(trustRootJson);
    if (!Array.isArray(parsed) || !parsed.every((item) => typeof item === 'string')) {
      return {
        ok: false,
        keyCount: 0,
        fingerprints: [],
        error: 'trust root inválido: esperado array JSON de chaves hex',
      };
    }
    const fingerprints: string[] = [];
    for (const raw of parsed) {
      const cleaned = raw.startsWith('0x') ? raw.slice(2) : raw;
      if (!/^[0-9a-fA-F]{64}$/.test(cleaned) && !/^[0-9a-fA-F]{3904}$/.test(cleaned)) {
        return {
          ok: false,
          keyCount: 0,
          fingerprints: [],
          error: `trust root inválido: chave \`${raw}\`: esperava 32 bytes`,
        };
      }
      const lower = cleaned.toLowerCase();
      fingerprints.push(`${lower.slice(0, 4)}…${lower.slice(-4)}`);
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
}

function setFieldValue(field: HTMLInputElement | HTMLTextAreaElement, value: string): void {
  const proto =
    field instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : HTMLInputElement.prototype;
  const descriptor = Object.getOwnPropertyDescriptor(proto, 'value');
  act(() => {
    descriptor?.set?.call(field, value);
    field.dispatchEvent(new Event('input', { bubbles: true }));
    field.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

function selectOption(select: HTMLSelectElement, value: string): void {
  const descriptor = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value');
  act(() => {
    descriptor?.set?.call(select, value);
    select.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

async function flushAsync(delayMs = 280): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await new Promise((resolve) => setTimeout(resolve, delayMs));
  });
}

async function waitForSelector<T extends Element>(
  container: HTMLElement,
  selector: string,
): Promise<T> {
  for (let i = 0; i < 40; i++) {
    const found = container.querySelector<T>(selector);
    if (found) return found;
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 10));
    });
  }
  throw new Error(`Selector not found: ${selector}`);
}

describe('App — perfis locais de trust root, validação WASM e persistência', () => {
  beforeEach(() => {
    window.localStorage.clear();
    verifyState.verifyAttestation.mockReset();
    verifyState.verifyAttestation.mockReturnValue({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    });
    verifyState.validateTrustRoot.mockReset();
    verifyState.validateTrustRoot.mockImplementation(realisticMockValidate);
    verifyState.loadVerify.mockReset();
    verifyState.loadVerify.mockResolvedValue({
      verifyAttestation: async (a, t) => verifyState.verifyAttestation(a, t),
      validateTrustRoot: async (t, options) => verifyState.validateTrustRoot(t, options),
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
      dispose: vi.fn(),
    });
  });

  it('pré-selecciona o perfil oficial com armazenamento vazio e permite verificar sem colar chaves hex', async () => {
    const { container } = render(<DesktopApp />);
    await flushAsync();

    click(await waitForSelector<HTMLElement>(container, '[data-testid="nav-tab-trust-roots"]'));
    const select = await waitForSelector<HTMLSelectElement>(
      container,
      '[data-testid="trust-root-profile-select"]',
    );
    await flushAsync();
    expect(select.value).toBe(DEFAULT_PRESET_ID);
    expect(container.textContent).toContain('43a7…fd3c');

    // Alternar para Modo Legado (JSON) e verificar usando o trust root predefinido
    click(await waitForSelector<HTMLElement>(container, '[data-testid="nav-tab-legacy-json"]'));
    const attestationField = await waitForSelector<HTMLTextAreaElement>(container, '#attestation');
    setFieldValue(attestationField, VALID_SAMPLE_ATTESTATION_JSON);

    const submitBtn = await waitForSelector<HTMLButtonElement>(
      container,
      'main button[type="submit"]',
    );
    expect(submitBtn.disabled).toBe(false);

    const form = attestationField.closest('form');
    expect(form).not.toBeNull();
    act(() => {
      form?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushAsync();

    expect(verifyState.verifyAttestation).toHaveBeenCalledWith(
      VALID_SAMPLE_ATTESTATION_JSON,
      OFFICIAL_RELEASE_TRUST_ROOT_JSON,
    );
    expect(container.textContent).toContain('Verificada');
  });

  it('cria um perfil personalizado, persiste em localStorage, restaura após reload e permite renomear/eliminar', async () => {
    const first = render(<DesktopApp />);
    await flushAsync();

    click(
      await waitForSelector<HTMLElement>(first.container, '[data-testid="nav-tab-trust-roots"]'),
    );
    const select = await waitForSelector<HTMLSelectElement>(
      first.container,
      '[data-testid="trust-root-profile-select"]',
    );
    selectOption(select, DEV_LOCAL_PRESET_ID);
    await flushAsync(50);

    // Duplicar preset somente leitura e renomear para criar perfil personalizado persistido
    click(
      await waitForSelector<HTMLElement>(
        first.container,
        '[data-testid="trust-root-duplicate-btn"]',
      ),
    );
    await flushAsync(50);
    click(
      await waitForSelector<HTMLElement>(first.container, '[data-testid="trust-root-rename-btn"]'),
    );
    const nameInput = await waitForSelector<HTMLInputElement>(
      first.container,
      '[data-testid="trust-root-name-input"]',
    );
    setFieldValue(nameInput, 'Equipa Auditoria');
    click(
      await waitForSelector<HTMLElement>(
        first.container,
        '[data-testid="trust-root-confirm-rename-btn"]',
      ),
    );
    await flushAsync(50);

    expect(first.container.textContent).toContain('Equipa Auditoria');
    cleanupAll();

    // Simular reload da página: novo render restaura lista e selecção activa a partir de localStorage
    const reloaded = render(<DesktopApp />);
    await flushAsync();

    click(
      await waitForSelector<HTMLElement>(reloaded.container, '[data-testid="nav-tab-trust-roots"]'),
    );
    const reloadedSelect = await waitForSelector<HTMLSelectElement>(
      reloaded.container,
      '[data-testid="trust-root-profile-select"]',
    );
    const customOption = Array.from(reloadedSelect.options).find((opt) =>
      opt.textContent?.includes('Equipa Auditoria'),
    );
    expect(customOption).toBeDefined();
    expect(reloadedSelect.value).toBe(customOption?.value);

    // Renomear o perfil personalizado
    click(
      await waitForSelector<HTMLElement>(
        reloaded.container,
        '[data-testid="trust-root-rename-btn"]',
      ),
    );
    const renameInput = await waitForSelector<HTMLInputElement>(
      reloaded.container,
      '[data-testid="trust-root-name-input"]',
    );
    setFieldValue(renameInput, 'Auditoria PT');
    click(
      await waitForSelector<HTMLElement>(
        reloaded.container,
        '[data-testid="trust-root-confirm-rename-btn"]',
      ),
    );
    await flushAsync(50);

    expect(reloaded.container.textContent).toContain('Auditoria PT');

    // Excluir o perfil personalizado (com confirmação no diálogo) volta ao perfil predefinido oficial
    click(
      await waitForSelector<HTMLElement>(
        reloaded.container,
        '[data-testid="trust-root-delete-btn"]',
      ),
    );
    click(
      await waitForSelector<HTMLElement>(
        reloaded.container,
        '[data-testid="trust-root-delete-dialog-confirm"]',
      ),
    );
    await flushAsync(50);

    expect(reloaded.container.textContent).not.toContain('Auditoria PT');
    expect(reloadedSelect.value).toBe(DEFAULT_PRESET_ID);
  });

  it('importa arquivo JSON válido como novo perfil e rejeita chaves curtas com erro inline', async () => {
    const { container } = render(<DesktopApp />);
    await flushAsync();

    click(await waitForSelector<HTMLElement>(container, '[data-testid="nav-tab-trust-roots"]'));
    const selectorRoot = await waitForSelector<HTMLElement>(
      container,
      '[data-testid="trust-root-selector"]',
    );
    const fileInput = selectorRoot.querySelector('input[type="file"]') as HTMLInputElement;
    expect(fileInput).not.toBeNull();

    // 1. Importar arquivo válido -> abre formulário inline com nome sugerido e salva novo perfil
    const validFile = new File([VALID_SAMPLE_TRUST_ROOT_JSON], 'chaves-organizacao.json', {
      type: 'application/json',
    });
    Object.defineProperty(fileInput, 'files', { value: [validFile], configurable: true });
    act(() => {
      fileInput.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await flushAsync();

    click(
      await waitForSelector<HTMLElement>(container, '[data-testid="trust-root-confirm-save-btn"]'),
    );
    await flushAsync();

    const select = await waitForSelector<HTMLSelectElement>(
      container,
      '[data-testid="trust-root-profile-select"]',
    );
    const importedOption = Array.from(select.options).find((opt) =>
      opt.textContent?.includes('chaves-organizacao'),
    );
    expect(importedOption).toBeDefined();
    expect(select.value).toBe(importedOption?.value);

    // 2. Importar arquivo com chave de comprimento inválido -> mostra erro inline
    const badKeyFile = new File(['["abcd"]'], 'curta.json', { type: 'application/json' });
    Object.defineProperty(fileInput, 'files', { value: [badKeyFile], configurable: true });
    act(() => {
      fileInput.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await flushAsync();

    const alert = await waitForSelector<HTMLElement>(
      container,
      '[data-testid="trust-root-inline-error"]',
    );
    expect(alert.getAttribute('role')).toBe('alert');
    expect(alert.textContent).toContain('32 bytes');
    expect(verifyState.verifyAttestation).not.toHaveBeenCalled();
  });

  it('degrada de forma limpa quando localStorage contém dados corrompidos', async () => {
    window.localStorage.setItem(TRUST_ROOT_STORAGE_KEY, '{corrompido');

    const { container } = render(<DesktopApp />);
    await flushAsync();

    click(await waitForSelector<HTMLElement>(container, '[data-testid="nav-tab-trust-roots"]'));
    const notice = await waitForSelector<HTMLElement>(
      container,
      '[data-testid="trust-root-storage-notice"]',
    );
    expect(notice.textContent).toContain('corrompidos');

    const select = await waitForSelector<HTMLSelectElement>(
      container,
      '[data-testid="trust-root-profile-select"]',
    );
    expect(select.value).toBe(DEFAULT_PRESET_ID);
  });

  it('debounces rapid trust root edits by 250ms and aborts in-flight validation on edit/unmount', async () => {
    vi.useFakeTimers();
    try {
      const signals: AbortSignal[] = [];
      verifyState.validateTrustRoot.mockImplementation((_t, options) => {
        if (options?.signal) {
          signals.push(options.signal);
        }
        return new Promise<TrustRootValidation>((_resolve, reject) => {
          const onAbort = () => {
            const err = new Error('aborted');
            err.name = 'AbortError';
            reject(err);
          };
          if (options?.signal?.aborted) {
            onAbort();
          } else {
            options?.signal?.addEventListener('abort', onAbort, { once: true });
          }
        });
      });

      const { container } = render(<DesktopApp />);
      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });

      click(container.querySelector('[data-testid="nav-tab-trust-roots"]') as HTMLElement);
      for (let i = 0; i < 10; i++) {
        await act(async () => {
          await Promise.resolve();
          vi.advanceTimersByTime(20);
        });
        if (container.querySelector('[data-testid="trust-root-manual-toggle"]')) break;
      }

      // Abrir editor manual local do TrustRootSelector (debounced em 250ms)
      click(container.querySelector('[data-testid="trust-root-manual-toggle"]') as HTMLElement);
      await act(async () => {
        vi.advanceTimersByTime(260);
        await Promise.resolve();
      });

      verifyState.validateTrustRoot.mockClear();
      signals.length = 0;

      const trustRootField = container.querySelector(
        '[data-testid="trust-root-textarea"]',
      ) as HTMLTextAreaElement;
      expect(trustRootField).not.toBeNull();

      // Rapid 5-keystroke burst within 250ms should coalesce into 1 validateTrustRoot call
      for (let i = 0; i < 5; i += 1) {
        setFieldValue(trustRootField, `["${'a'.repeat(60 + i)}"]`);
        await act(async () => {
          vi.advanceTimersByTime(40);
        });
      }
      expect(verifyState.validateTrustRoot).toHaveBeenCalledTimes(0);

      // After 250ms settles, validation runs with an AbortSignal
      await act(async () => {
        vi.advanceTimersByTime(250);
        await Promise.resolve();
      });
      expect(verifyState.validateTrustRoot).toHaveBeenCalledTimes(1);
      expect(signals).toHaveLength(1);
      const firstSignal = signals[0];
      expect(firstSignal.aborted).toBe(false);

      // Editing again immediately aborts the previous signal
      setFieldValue(trustRootField, `["${'b'.repeat(64)}"]`);
      expect(firstSignal.aborted).toBe(true);

      await act(async () => {
        vi.advanceTimersByTime(250);
        await Promise.resolve();
      });
      expect(signals).toHaveLength(2);
      const secondSignal = signals[1];
      expect(secondSignal.aborted).toBe(false);

      // Unmounting aborts the latest signal cleanly
      cleanupAll();
      expect(secondSignal.aborted).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });
});
