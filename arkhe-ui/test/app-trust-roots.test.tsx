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
      validateTrustRoot: async (t) => verifyState.validateTrustRoot(t),
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
      dispose: vi.fn(),
    });
  });

  it('pré-selecciona o perfil oficial com armazenamento vazio e permite verificar sem colar chaves hex', async () => {
    const { container } = render(<DesktopApp />);
    await flushAsync();

    const officialBtn = Array.from(container.querySelectorAll('button')).find(
      (b) => b.textContent === 'Arkhe Oficial (Lançamento)',
    ) as HTMLButtonElement;
    expect(officialBtn).toBeDefined();
    expect(officialBtn.getAttribute('aria-pressed')).toBe('true');

    // Contagem de chaves e impressões digitais mostradas sem abrir o editor
    expect(container.textContent).toContain('4 chaves Ed25519 válidas');
    expect(container.textContent).toContain('43a7…fd3c');

    // Colar apenas a atestação habilita Verificar com o trust root predefinido
    const attestationField = container.querySelector('#attestation') as HTMLTextAreaElement;
    setFieldValue(attestationField, VALID_SAMPLE_ATTESTATION_JSON);

    const submitBtn = container.querySelector('button[type="submit"]') as HTMLButtonElement;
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

  it('cria um perfil personalizado, persiste em localStorage, restaura após reload e permite renomear/eliminar', async () => {
    const first = render(<DesktopApp />);
    await flushAsync();

    // Mudar para Desenvolvimento local
    const devBtn = Array.from(first.container.querySelectorAll('button')).find(
      (b) => b.textContent === 'Desenvolvimento local',
    ) as HTMLButtonElement;
    click(devBtn);
    expect(devBtn.getAttribute('aria-pressed')).toBe('true');

    // Salvar como novo perfil personalizado
    const saveBtn = Array.from(first.container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Salvar perfil'),
    ) as HTMLButtonElement;
    click(saveBtn);

    const nameInput = first.container.querySelector('#trust-root-profile-name') as HTMLInputElement;
    setFieldValue(nameInput, 'Equipa Auditoria');

    const confirmSaveBtn = Array.from(first.container.querySelectorAll('button')).find(
      (b) => b.textContent === 'Salvar',
    ) as HTMLButtonElement;
    click(confirmSaveBtn);

    expect(first.container.textContent).toContain('Equipa Auditoria');
    cleanupAll();

    // Simular reload da página: novo render restaura lista e selecção activa
    const reloaded = render(<DesktopApp />);
    await flushAsync();

    const customBtn = Array.from(reloaded.container.querySelectorAll('button')).find(
      (b) => b.textContent === 'Equipa Auditoria',
    ) as HTMLButtonElement;
    expect(customBtn).toBeDefined();
    expect(customBtn.getAttribute('aria-pressed')).toBe('true');

    // Renomear o perfil personalizado
    const renameBtn = Array.from(reloaded.container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Renomear'),
    ) as HTMLButtonElement;
    click(renameBtn);

    const renameInput = reloaded.container.querySelector(
      '#trust-root-profile-name',
    ) as HTMLInputElement;
    setFieldValue(renameInput, 'Auditoria PT');

    const confirmRenameBtn = Array.from(reloaded.container.querySelectorAll('button')).find(
      (b) => b.textContent === 'Confirmar',
    ) as HTMLButtonElement;
    click(confirmRenameBtn);

    expect(reloaded.container.textContent).toContain('Auditoria PT');

    // Excluir o perfil personalizado volta em segurança ao perfil predefinido oficial
    const deleteBtn = Array.from(reloaded.container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Excluir'),
    ) as HTMLButtonElement;
    click(deleteBtn);

    expect(reloaded.container.textContent).not.toContain('Auditoria PT');
    const officialAfterDelete = Array.from(reloaded.container.querySelectorAll('button')).find(
      (b) => b.textContent === 'Arkhe Oficial (Lançamento)',
    ) as HTMLButtonElement;
    expect(officialAfterDelete.getAttribute('aria-pressed')).toBe('true');
  });

  it('importa ficheiro JSON válido como novo perfil e bloqueia Verificar em JSON malformado ou chaves curtas', async () => {
    const { container } = render(<DesktopApp />);
    await flushAsync();

    const attestationField = container.querySelector('#attestation') as HTMLTextAreaElement;
    setFieldValue(attestationField, VALID_SAMPLE_ATTESTATION_JSON);

    const fileInput = container.querySelector(
      '.app-trust-root__actions input[type="file"]',
    ) as HTMLInputElement;
    const submitBtn = container.querySelector('button[type="submit"]') as HTMLButtonElement;

    // 1. Importar ficheiro válido -> cria e selecciona novo perfil
    const validFile = new File([VALID_SAMPLE_TRUST_ROOT_JSON], 'chaves-organizacao.json', {
      type: 'application/json',
    });
    Object.defineProperty(fileInput, 'files', { value: [validFile], configurable: true });
    act(() => {
      fileInput.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await flushAsync();

    const importedBtn = Array.from(container.querySelectorAll('button')).find(
      (b) => b.textContent === 'chaves-organizacao',
    ) as HTMLButtonElement;
    expect(importedBtn).toBeDefined();
    expect(importedBtn.getAttribute('aria-pressed')).toBe('true');
    expect(submitBtn.disabled).toBe(false);

    // 2. Importar ficheiro com chave de comprimento inválido -> mostra erro inline e desactiva Verificar
    const badKeyFile = new File(['["abcd"]'], 'curta.json', { type: 'application/json' });
    Object.defineProperty(fileInput, 'files', { value: [badKeyFile], configurable: true });
    act(() => {
      fileInput.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await flushAsync();

    expect(submitBtn.disabled).toBe(true);
    const alert = container.querySelector('.app-intake__errors[role="alert"]');
    expect(alert).not.toBeNull();
    expect(alert?.textContent).toContain('curta.json');
    expect(alert?.textContent).toContain('Raiz de confiança inválida');
    expect(verifyState.verifyAttestation).not.toHaveBeenCalled();
  });

  it('desactiva Verificar quando o trust root fica vazio e mostra erro em português', async () => {
    const { container } = render(<DesktopApp />);
    await flushAsync();

    const attestationField = container.querySelector('#attestation') as HTMLTextAreaElement;
    const trustRootField = container.querySelector('#trust-root') as HTMLTextAreaElement;
    const submitBtn = container.querySelector('button[type="submit"]') as HTMLButtonElement;

    setFieldValue(attestationField, VALID_SAMPLE_ATTESTATION_JSON);
    expect(submitBtn.disabled).toBe(false);

    setFieldValue(trustRootField, '[]');
    await flushAsync();
    expect(submitBtn.disabled).toBe(true);
    expect(container.textContent).toContain('A raiz de confiança está vazia');

    const form = container.querySelector('form');
    expect(form).not.toBeNull();
    act(() => {
      form?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    expect(verifyState.verifyAttestation).not.toHaveBeenCalled();
  });

  it('degrada de forma limpa quando localStorage contém dados corrompidos', async () => {
    window.localStorage.setItem(TRUST_ROOT_STORAGE_KEY, '{corrompido');

    const { container } = render(<DesktopApp />);
    await flushAsync();

    expect(container.textContent).toContain('corrompidos');
    const officialBtn = Array.from(container.querySelectorAll('button')).find(
      (b) => b.textContent === 'Arkhe Oficial (Lançamento)',
    ) as HTMLButtonElement;
    expect(officialBtn.getAttribute('aria-pressed')).toBe('true');
  });

  it('debounces rapid trust root edits by 250ms and aborts in-flight validation on edit/unmount', async () => {
    vi.useFakeTimers();
    try {
      const signals: AbortSignal[] = [];
      verifyState.validateTrustRoot.mockImplementation((t, options) => {
        if (options?.signal) {
          signals.push(options.signal);
        }
        return realisticMockValidate(t);
      });

      const { container } = render(<DesktopApp />);
      await act(async () => {
        await Promise.resolve();
        await Promise.resolve();
      });
      await act(async () => {
        vi.advanceTimersByTime(260);
        await Promise.resolve();
      });

      verifyState.validateTrustRoot.mockClear();
      signals.length = 0;

      const trustRootField = container.querySelector('#trust-root') as HTMLTextAreaElement;
      expect(trustRootField).not.toBeNull();

      // Rapid 5-keystroke burst within 250ms should coalesce into 1 validateTrustRoot call
      for (let i = 0; i < 5; i += 1) {
        setFieldValue(trustRootField, `["${'a'.repeat(60 + i)}"]`);
        await act(async () => {
          vi.advanceTimersByTime(40);
        });
      }
      expect(verifyState.validateTrustRoot).toHaveBeenCalledTimes(0);

      // After 250ms settles, exactly 1 call runs with an AbortSignal
      await act(async () => {
        vi.advanceTimersByTime(250);
        await Promise.resolve();
      });
      expect(verifyState.validateTrustRoot).toHaveBeenCalledTimes(1);
      expect(signals).toHaveLength(1);
      expect(signals[0].aborted).toBe(false);

      // Editing again immediately aborts the previous signal
      setFieldValue(trustRootField, `["${'b'.repeat(64)}"]`);
      expect(signals[0].aborted).toBe(true);

      await act(async () => {
        vi.advanceTimersByTime(250);
        await Promise.resolve();
      });
      expect(signals).toHaveLength(2);
      expect(signals[1].aborted).toBe(false);

      // Unmounting aborts the latest signal cleanly
      cleanupAll();
      expect(signals[1].aborted).toBe(true);
    } finally {
      vi.useRealTimers();
    }
  });
});
