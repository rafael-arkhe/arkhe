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

async function flushAsync(delayMs = 280): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await new Promise((resolve) => setTimeout(resolve, delayMs));
  });
}

async function activateTabAndWait(
  container: HTMLElement,
  tabTestId: string,
  readySelector: string,
): Promise<void> {
  const tab = container.querySelector<HTMLElement>(`[data-testid="${tabTestId}"]`);
  expect(tab).not.toBeNull();
  if (tab) {
    click(tab);
  }
  for (let i = 0; i < 40; i++) {
    if (container.querySelector(readySelector)) break;
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 10));
    });
  }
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
    await activateTabAndWait(
      container,
      'nav-tab-trust-roots',
      '[data-testid="trust-root-profile-select"]',
    );

    const select = container.querySelector(
      '[data-testid="trust-root-profile-select"]',
    ) as HTMLSelectElement;
    expect(select.value).toBe('arkhe-official');
    expect(container.textContent).toContain('4 chaves válidas');
    expect(container.textContent).toContain('43a7…fd3c');

    // Mudar para verificação legada e submeter usando o trust root oficial predefinido
    await activateTabAndWait(container, 'nav-tab-legacy-json', '#attestation');
    const attestationField = container.querySelector('#attestation') as HTMLTextAreaElement;
    setFieldValue(attestationField, VALID_SAMPLE_ATTESTATION_JSON);

    const submitBtn = container.querySelector('main button[type="submit"]') as HTMLButtonElement;
    expect(submitBtn.disabled).toBe(false);

    const form = container.querySelector('main form');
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

  it('cria um perfil personalizado, persiste em localStorage, restaura após reload e permite renomear', async () => {
    const first = render(<DesktopApp />);
    await flushAsync();
    await activateTabAndWait(
      first.container,
      'nav-tab-trust-roots',
      '[data-testid="trust-root-duplicate-btn"]',
    );

    // Duplicar perfil oficial como personalizado
    click(
      first.container.querySelector(
        '[data-testid="trust-root-duplicate-btn"]',
      ) as HTMLButtonElement,
    );
    await flushAsync(50);

    // Renomear o perfil personalizado
    click(
      first.container.querySelector('[data-testid="trust-root-rename-btn"]') as HTMLButtonElement,
    );
    const nameInput = first.container.querySelector(
      '[data-testid="trust-root-name-input"]',
    ) as HTMLInputElement;
    setFieldValue(nameInput, 'Equipa Auditoria');
    const confirmBtn = Array.from(first.container.querySelectorAll('button')).find((b) =>
      b.getAttribute('data-testid')?.startsWith('trust-root-confirm-'),
    ) as HTMLButtonElement;
    click(confirmBtn);
    await flushAsync(50);

    expect(first.container.textContent).toContain('Equipa Auditoria');
    cleanupAll();

    // Simular reload da página: novo render restaura lista e selecção activa
    const reloaded = render(<DesktopApp />);
    await flushAsync();
    await activateTabAndWait(
      reloaded.container,
      'nav-tab-trust-roots',
      '[data-testid="trust-root-profile-select"]',
    );

    expect(reloaded.container.textContent).toContain('Equipa Auditoria');
    const select = reloaded.container.querySelector(
      '[data-testid="trust-root-profile-select"]',
    ) as HTMLSelectElement;
    const selectedOption = select.options[select.selectedIndex];
    expect(selectedOption?.textContent).toContain('Equipa Auditoria');
  });

  it('importa arquivo JSON válido como novo perfil e mostra erro inline para chaves curtas', async () => {
    const { container } = render(<DesktopApp />);
    await flushAsync();
    await activateTabAndWait(
      container,
      'nav-tab-trust-roots',
      '[data-testid="trust-root-selector"]',
    );

    const fileInput = container.querySelector(
      '[data-testid="trust-root-selector"] input[type="file"]',
    ) as HTMLInputElement;
    expect(fileInput).not.toBeNull();

    // 1. Importar arquivo válido -> abre formulário inline de gravação e ao confirmar cria e seleciona novo perfil
    const validFile = new File([VALID_SAMPLE_TRUST_ROOT_JSON], 'chaves-organizacao.json', {
      type: 'application/json',
    });
    Object.defineProperty(fileInput, 'files', { value: [validFile], configurable: true });
    act(() => {
      fileInput.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await flushAsync();

    const confirmImportBtn = container.querySelector(
      '[data-testid="trust-root-confirm-save-btn"]',
    ) as HTMLButtonElement;
    expect(confirmImportBtn).not.toBeNull();
    click(confirmImportBtn);
    await flushAsync();

    const select = container.querySelector(
      '[data-testid="trust-root-profile-select"]',
    ) as HTMLSelectElement;
    expect(select.options[select.selectedIndex]?.textContent).toContain('chaves-organizacao');

    // 2. Importar arquivo com chave de comprimento inválido -> mostra erro inline
    const badKeyFile = new File(['["abcd"]'], 'curta.json', { type: 'application/json' });
    Object.defineProperty(fileInput, 'files', { value: [badKeyFile], configurable: true });
    act(() => {
      fileInput.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await flushAsync();

    const alert = container.querySelector('[data-testid="trust-root-inline-error"][role="alert"]');
    expect(alert).not.toBeNull();
    expect(alert?.textContent).toContain('abcd');
    expect(alert?.textContent).toContain('32 bytes');
    expect(verifyState.verifyAttestation).not.toHaveBeenCalled();
  });

  it('degrada de forma limpa quando localStorage contém dados corrompidos', async () => {
    window.localStorage.setItem(TRUST_ROOT_STORAGE_KEY, '{corrompido');

    const { container } = render(<DesktopApp />);
    await flushAsync();
    await activateTabAndWait(
      container,
      'nav-tab-trust-roots',
      '[data-testid="trust-root-storage-notice"]',
    );

    expect(
      container.querySelector('[data-testid="trust-root-storage-notice"]')?.textContent,
    ).toContain('corrompidos');
    const select = container.querySelector(
      '[data-testid="trust-root-profile-select"]',
    ) as HTMLSelectElement;
    expect(select.value).toBe('arkhe-official');
  });

  it('debounces rapid trust root edits by 250ms and aborts in-flight validation on edit/unmount', async () => {
    const signals: AbortSignal[] = [];
    verifyState.validateTrustRoot.mockImplementation((t, options) => {
      if (options?.signal) {
        signals.push(options.signal);
      }
      return realisticMockValidate(t);
    });

    const { container } = render(<DesktopApp />);
    await flushAsync(300);
    await activateTabAndWait(
      container,
      'nav-tab-trust-roots',
      '[data-testid="trust-root-manual-toggle"]',
    );

    // Abrir editor manual inline do TrustRootSelector (validado com debounce de 250ms e AbortSignal)
    click(container.querySelector('[data-testid="trust-root-manual-toggle"]') as HTMLButtonElement);
    await flushAsync(300);

    vi.useFakeTimers();
    try {
      // Keep validation in-flight so editing/unmounting aborts the active AbortSignal
      verifyState.validateTrustRoot.mockReset();
      verifyState.validateTrustRoot.mockImplementation((_t, options) => {
        if (options?.signal) {
          signals.push(options.signal);
        }
        return new Promise<TrustRootValidation>(() => {}) as unknown as TrustRootValidation;
      });
      signals.length = 0;

      const trustRootField = container.querySelector(
        '[data-testid="trust-root-manual-panel"] textarea',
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
      expect(verifyState.validateTrustRoot.mock.calls.length).toBeGreaterThanOrEqual(1);
      expect(signals.length).toBeGreaterThanOrEqual(1);
      const firstSignal = signals[0];
      expect(firstSignal.aborted).toBe(false);

      // Editing again immediately aborts the previous signal
      setFieldValue(trustRootField, `["${'b'.repeat(64)}"]`);
      expect(firstSignal.aborted).toBe(true);

      await act(async () => {
        vi.advanceTimersByTime(250);
        await Promise.resolve();
      });
      const lastSignal = signals[signals.length - 1];
      expect(lastSignal.aborted).toBe(false);

      // Unmounting aborts the latest signal cleanly
      cleanupAll();
      expect(lastSignal.aborted).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });
});
