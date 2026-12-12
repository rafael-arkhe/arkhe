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

vi.mock('../src/app/updater-adapter', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/app/updater-adapter')>();
  return {
    ...actual,
    updaterRuntimeAvailable: () => false,
    checkForUpdate: vi.fn<() => Promise<UpdateCheck>>(),
  };
});

import { App } from '../src/app/App';
import { VALID_SAMPLE_ATTESTATION_JSON } from '../src/app/sample-fixtures';
import {
  DEV_LOCAL_PRESET_ID,
  OFFICIAL_RELEASE_TRUST_ROOT_JSON,
  TRUST_ROOT_STORAGE_KEY,
} from '../src/app/trust-root-store';

async function realisticMockValidate(trustRootJson: string): Promise<TrustRootValidation> {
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

describe('App — gaveta de Raízes de Confiança, validação e persistência', () => {
  beforeEach(() => {
    window.localStorage.clear();
    verifyState.verifyAttestation.mockReset();
    verifyState.verifyAttestation.mockResolvedValue({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      consistency: null,
      set: null,
      error: null,
    });
    verifyState.validateTrustRoot.mockReset();
    verifyState.validateTrustRoot.mockImplementation(async (t) => realisticMockValidate(t));
    verifyState.loadVerify.mockReset();
    verifyState.loadVerify.mockResolvedValue({
      verifyAttestation: (a, t) => verifyState.verifyAttestation(a, t),
      validateTrustRoot: (t) => verifyState.validateTrustRoot(t),
      verifyOvbBundle: async () => ({
        ok: true,
        passedPhases: 10,
        totalPhases: 10,
        passedChecks: 10,
        totalChecks: 10,
        metadata: {
          bundleId: 'sample',
          algorithm: 'ML-DSA-65',
          mmrRoot: 'abcd',
          receiptCount: 1,
        },
        phases: [],
        receipts: [],
      }),
      tamperOvbReceiptByte: async (bytes: Uint8Array) => bytes,
      dispose: vi.fn(),
    });
  });

  it('pré-seleciona o perfil oficial na pill do cabeçalho e permite verificar no modo JSON Legado sem colar chaves', async () => {
    const { container } = render(<App />);
    await flushAsync();

    const trigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-topbar-trigger"]',
    ) as HTMLButtonElement;
    expect(trigger).not.toBeNull();
    expect(trigger.textContent).toContain('Arkhe Oficial (Lançamento)');

    // Abrir gaveta e confirmar contagem de chaves + impressões digitais
    click(trigger);
    await flushAsync();
    const drawer = container.querySelector('[data-testid="trust-root-drawer"]') as HTMLElement;
    expect(drawer).not.toBeNull();
    expect(drawer.textContent).toContain('43a7…fd3c');

    // Fechar gaveta com Escape e confirmar foco restaurado
    act(() => {
      document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    });
    expect(container.querySelector('[data-testid="trust-root-drawer"]')).toBeNull();
    expect(document.activeElement).toBe(trigger);

    // Verificar no modo JSON Legado usando o perfil oficial ativo
    click(container.querySelector('[data-testid="toggle-legacy-mode"]') as HTMLElement);
    const attestationField = container.querySelector('main textarea') as HTMLTextAreaElement;
    setFieldValue(attestationField, VALID_SAMPLE_ATTESTATION_JSON);

    const form = container.querySelector('main form') as HTMLElement;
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

  it('cria um perfil personalizado na gaveta, persiste em localStorage, restaura após reload e permite excluir', async () => {
    const first = render(<App />);
    await flushAsync();

    click(
      first.container.querySelector('[data-testid="trust-root-topbar-trigger"]') as HTMLElement,
    );
    await flushAsync();

    click(first.container.querySelector('[data-testid="trust-root-new-btn"]') as HTMLElement);
    setFieldValue(
      first.container.querySelector('[data-testid="trust-root-editor-name"]') as HTMLInputElement,
      'Equipe Auditoria',
    );
    setFieldValue(
      first.container.querySelector(
        '[data-testid="trust-root-editor-json"]',
      ) as HTMLTextAreaElement,
      JSON.stringify(['a'.repeat(64)]),
    );
    await flushAsync();

    click(first.container.querySelector('[data-testid="trust-root-editor-save"]') as HTMLElement);
    await flushAsync();

    expect(
      first.container.querySelector('[data-testid="trust-root-topbar-trigger"]')?.textContent,
    ).toContain('Equipe Auditoria');
    cleanupAll();

    // Simular reload: seleção e lista restauradas do localStorage
    const reloaded = render(<App />);
    await flushAsync();
    click(reloaded.container.querySelector('[data-testid="nav-trust-roots"]')!);
    await flushAsync();

    expect(
      reloaded.container.querySelector('[data-testid="trust-root-topbar-trigger"]')?.textContent,
    ).toContain('Equipe Auditoria');

    // Abrir gaveta e excluir o perfil personalizado -> volta para o perfil oficial
    click(
      reloaded.container.querySelector('[data-testid="trust-root-topbar-trigger"]') as HTMLElement,
    );
    await flushAsync();

    const deleteBtn = reloaded.container.querySelector<HTMLButtonElement>(
      '[data-testid^="trust-root-delete-"]',
    ) as HTMLButtonElement;
    expect(deleteBtn).not.toBeNull();
    click(deleteBtn);
    await flushAsync();

    expect(
      reloaded.container.querySelector('[data-testid="trust-root-topbar-trigger"]')?.textContent,
    ).toContain('Arkhe Oficial (Lançamento)');
  });

  it('degrada de forma limpa quando localStorage contém dados corrompidos', async () => {
    window.localStorage.setItem(TRUST_ROOT_STORAGE_KEY, '{corrompido');

    const { container } = render(<App />);
    await flushAsync();

    expect(
      container.querySelector('[data-testid="trust-root-topbar-trigger"]')?.textContent,
    ).toContain('Arkhe Oficial (Lançamento)');

    click(container.querySelector('[data-testid="trust-root-topbar-trigger"]') as HTMLElement);
    await flushAsync();

    const drawer = container.querySelector('[data-testid="trust-root-drawer"]') as HTMLElement;
    expect(drawer.textContent).toContain('corrompidos');
  });
});
