import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { InspectionResult } from '../src/app/gguf-adapter';
import type { UpdateCheck } from '../src/app/updater-adapter';
import type { AttestationReport, TrustRootValidation, VerifyApi } from '../src/app/verify-adapter';
import { cleanupAll, click, render } from './render';

const verifyState = vi.hoisted(() => ({
  verifyAttestation: vi.fn<(a: string, t: string) => Promise<AttestationReport>>(),
  validateTrustRoot: vi.fn<(t: string) => Promise<TrustRootValidation>>(),
  loadVerify: vi.fn<() => Promise<VerifyApi>>(),
}));

vi.mock('../src/app/verify-adapter', () => ({
  loadVerify: () => verifyState.loadVerify(),
}));

vi.mock('../src/app/gguf-adapter', () => ({
  nativeInspectionAvailable: () => false,
  inspectGgufModel: vi.fn<() => Promise<InspectionResult>>(),
  pickGgufModelFile: vi.fn(),
  subscribeGgufFileDrop: () => () => {},
  verifyModelAttestation: vi.fn(),
}));

vi.mock('../src/app/updater-adapter', () => ({
  DEFAULT_APP_VERSION: '0.1.0',
  updaterRuntimeAvailable: () => false,
  checkForUpdate: vi.fn<() => Promise<UpdateCheck>>(),
  installUpdate: vi.fn(),
}));

import { App } from '../src/app/App';
import {
  VALID_SAMPLE_ATTESTATION_JSON,
  VALID_SAMPLE_TRUST_ROOT_JSON,
} from '../src/app/sample-fixtures';
import {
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
    if (parsed.length === 0) {
      return {
        ok: false,
        keyCount: 0,
        fingerprints: [],
        error: 'O trust root está vazio',
      };
    }
    const fingerprints: string[] = [];
    for (const raw of parsed) {
      const cleaned = raw.startsWith('0x') ? raw.slice(2) : raw;
      if (!/^[0-9a-fA-F]{64}$/.test(cleaned)) {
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

function setSelectValue(select: HTMLSelectElement, value: string): void {
  const descriptor = Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value');
  act(() => {
    descriptor?.set?.call(select, value);
    select.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

async function flushAsync(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

describe('App — perfis locais de trust root, validação WASM e persistência', () => {
  beforeEach(() => {
    window.localStorage.clear();
    verifyState.verifyAttestation.mockReset();
    verifyState.verifyAttestation.mockResolvedValue({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    });
    verifyState.validateTrustRoot.mockReset();
    verifyState.validateTrustRoot.mockImplementation(async (t) => realisticMockValidate(t));
    verifyState.loadVerify.mockReset();
    verifyState.loadVerify.mockResolvedValue({
      verifyAttestation: (a: string, t: string) => verifyState.verifyAttestation(a, t),
      validateTrustRoot: (t: string) => verifyState.validateTrustRoot(t),
      dispose: vi.fn(),
    } as unknown as VerifyApi);
  });

  it('pré-selecciona o perfil oficial com armazenamento vazio e permite verificar sem colar chaves hex', async () => {
    const { container } = render(<App />);
    await flushAsync();

    click(container.querySelector('[data-testid="toggle-legacy-mode"]')!);
    await flushAsync();

    const select = container.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    )!;
    expect(select.selectedOptions[0]?.textContent).toBe('Arkhe Oficial (Lançamento)');

    expect(container.textContent).toContain('3 chaves Ed25519 válidas');
    expect(container.textContent).toContain('43a7…fd3c');

    const submitBtn = container.querySelector('main button[type="submit"]') as HTMLButtonElement;
    expect(submitBtn.disabled).toBe(false);

    const form = container.querySelector('main form')!;
    act(() => {
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushAsync();

    expect(verifyState.verifyAttestation).toHaveBeenCalledWith(
      VALID_SAMPLE_ATTESTATION_JSON,
      OFFICIAL_RELEASE_TRUST_ROOT_JSON,
    );
    expect(container.textContent).toContain('Verificada');
  });

  it('cria um perfil personalizado em Raízes de Confiança, persiste em localStorage, restaura após reload e permite renomear/eliminar', async () => {
    const first = render(<App />);
    await flushAsync();

    click(first.container.querySelector('[data-testid="nav-trust-roots"]')!);
    await flushAsync();

    const select = first.container.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    )!;
    setSelectValue(select, DEV_LOCAL_PRESET_ID);
    await flushAsync();

    // Abrir editor manual, alterar JSON para habilitar Salvar como perfil e criar perfil personalizado
    click(first.container.querySelector('[data-testid="trust-root-manual-toggle"]')!);
    setFieldValue(
      first.container.querySelector('#trust-root') as HTMLTextAreaElement,
      `[\n  "${'1'.repeat(64)}"\n]`,
    );
    click(first.container.querySelector('[data-testid="trust-root-save-manual-btn"]')!);

    const nameInput = first.container.querySelector<HTMLInputElement>(
      '[data-testid="trust-root-name-input"]',
    )!;
    setFieldValue(nameInput, 'Equipe Auditoria');
    click(first.container.querySelector('[data-testid="trust-root-confirm-save-btn"]')!);
    await flushAsync();

    expect(select.selectedOptions[0]?.textContent).toBe('Equipe Auditoria');
    cleanupAll();

    // Simular reload da página: novo render restaura lista e seleção ativa
    const reloaded = render(<App />);
    await flushAsync();
    click(reloaded.container.querySelector('[data-testid="nav-trust-roots"]')!);
    await flushAsync();

    const reloadedSelect = reloaded.container.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    )!;
    expect(reloadedSelect.selectedOptions[0]?.textContent).toBe('Equipe Auditoria');

    // Renomear o perfil personalizado
    click(reloaded.container.querySelector('[data-testid="trust-root-rename-btn"]')!);
    const renameInput = reloaded.container.querySelector<HTMLInputElement>(
      '[data-testid="trust-root-name-input"]',
    )!;
    setFieldValue(renameInput, 'Auditoria BR');
    click(reloaded.container.querySelector('[data-testid="trust-root-confirm-rename-btn"]')!);
    await flushAsync();

    expect(reloadedSelect.selectedOptions[0]?.textContent).toBe('Auditoria BR');

    // Eliminar o perfil personalizado volta ao perfil oficial
    click(reloaded.container.querySelector('[data-testid="trust-root-delete-btn"]')!);
    await flushAsync();

    expect(reloadedSelect.selectedOptions[0]?.textContent).toBe('Arkhe Oficial (Lançamento)');
  });

  it('importa ficheiro JSON válido como novo perfil e bloqueia importação com chaves curtas', async () => {
    const { container } = render(<App />);
    await flushAsync();

    click(container.querySelector('[data-testid="toggle-legacy-mode"]')!);
    await flushAsync();

    const fileInput = container.querySelector<HTMLInputElement>(
      '[data-testid="trust-root-import-input"]',
    )!;
    const select = container.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    )!;

    // 1. Importar arquivo válido -> confirma e seleciona novo perfil
    const validFile = new File([VALID_SAMPLE_TRUST_ROOT_JSON], 'chaves-organizacao.json', {
      type: 'application/json',
    });
    Object.defineProperty(fileInput, 'files', { value: [validFile], configurable: true });
    act(() => {
      fileInput.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await flushAsync();

    click(container.querySelector('[data-testid="trust-root-confirm-save-btn"]')!);
    await flushAsync();

    expect(select.selectedOptions[0]?.textContent).toBe('chaves-organizacao');

    // 2. Importar arquivo com chave curta -> mostra erro inline e preserva perfil anterior
    const badKeyFile = new File(['["abcd"]'], 'curta.json', { type: 'application/json' });
    Object.defineProperty(fileInput, 'files', { value: [badKeyFile], configurable: true });
    act(() => {
      fileInput.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await flushAsync();

    const inlineError = container.querySelector('[data-testid="trust-root-inline-error"]');
    expect(inlineError).not.toBeNull();
    expect(inlineError?.textContent).toContain('32 bytes');
  });

  it('desactiva Verificar quando o trust root fica vazio e mostra erro em português', async () => {
    const { container } = render(<App />);
    await flushAsync();

    click(container.querySelector('[data-testid="toggle-legacy-mode"]')!);
    await flushAsync();

    click(container.querySelector('[data-testid="trust-root-manual-toggle"]')!);
    const trustRootField = container.querySelector('#trust-root') as HTMLTextAreaElement;
    const submitBtn = container.querySelector('main button[type="submit"]') as HTMLButtonElement;
    expect(submitBtn.disabled).toBe(false);

    setFieldValue(trustRootField, '[]');
    await flushAsync();

    expect(submitBtn.disabled).toBe(true);
    expect(container.textContent).toContain('O trust root está vazio');

    const form = container.querySelector('main form')!;
    act(() => {
      form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    expect(verifyState.verifyAttestation).not.toHaveBeenCalled();
  });

  it('degrada de forma limpa quando localStorage contém dados corrompidos', async () => {
    window.localStorage.setItem(TRUST_ROOT_STORAGE_KEY, '{corrompido');

    const { container } = render(<App />);
    await flushAsync();

    click(container.querySelector('[data-testid="nav-trust-roots"]')!);
    await flushAsync();

    expect(container.textContent).toContain('corrompidos');
    const select = container.querySelector<HTMLSelectElement>(
      '[data-testid="trust-root-profile-select"]',
    )!;
    expect(select.selectedOptions[0]?.textContent).toBe('Arkhe Oficial (Lançamento)');
  });
});
