import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { InspectionResult } from '../src/app/gguf-adapter';
import type { UpdateCheck } from '../src/app/updater-adapter';
import type { AttestationReport, VerifyApi } from '../src/app/verify-adapter';
import { click, render } from './render';

const verifyState = vi.hoisted(() => ({
  verifyAttestation: vi.fn<(a: string, t: string) => Promise<AttestationReport>>(),
  loadVerify: vi.fn<() => Promise<VerifyApi>>(),
}));

const ggufState = vi.hoisted(() => ({
  nativeAvailable: true,
  inspectGgufModel: vi.fn<(path: string) => Promise<InspectionResult>>(),
}));

const updaterState = vi.hoisted(() => ({
  updaterAvailable: true,
  checkForUpdate: vi.fn<() => Promise<UpdateCheck>>(),
}));

vi.mock('../src/app/verify-adapter', () => ({
  loadVerify: () => verifyState.loadVerify(),
}));

vi.mock('../src/app/gguf-adapter', () => ({
  nativeInspectionAvailable: () => ggufState.nativeAvailable,
  inspectGgufModel: (path: string) => ggufState.inspectGgufModel(path),
  pickGgufModelFile: vi.fn(),
  subscribeGgufFileDrop: () => () => {},
  verifyModelAttestation: vi.fn(),
}));

vi.mock('../src/app/updater-adapter', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/app/updater-adapter')>();
  return {
    ...actual,
    updaterRuntimeAvailable: () => updaterState.updaterAvailable,
    checkForUpdate: () => updaterState.checkForUpdate(),
    installUpdate: vi.fn(),
  };
});

import { App } from '../src/app/App';

function setInputValue(input: HTMLInputElement | HTMLTextAreaElement, value: string): void {
  const proto =
    input instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : HTMLInputElement.prototype;
  const descriptor = Object.getOwnPropertyDescriptor(proto, 'value');
  act(() => {
    descriptor?.set?.call(input, value);
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
  });
}

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
  });
}

function normalizeSpaces(value: string | null | undefined): string {
  return (value ?? '').replace(/\u00a0|\u202f/g, ' ');
}

function makeMockApi(): VerifyApi {
  return {
    verifyAttestation: (a, t) => verifyState.verifyAttestation(a, t),
    validateTrustRoot: async () => ({
      ok: true,
      keyCount: 3,
      fingerprints: ['43a7…fd3c'],
      error: null,
    }),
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
  };
}

describe('App polish — transições de estado, progresso, formatação pt-BR e gavetas', () => {
  beforeEach(() => {
    window.localStorage.clear();
    verifyState.verifyAttestation.mockReset();
    verifyState.loadVerify.mockReset();
    verifyState.loadVerify.mockResolvedValue(makeMockApi());

    ggufState.nativeAvailable = true;
    ggufState.inspectGgufModel.mockReset();

    updaterState.updaterAvailable = true;
    updaterState.checkForUpdate.mockReset();
  });

  it('mostra status carregando e habilita submissão quando o verificador local fica pronto', async () => {
    let resolveWasm!: (api: VerifyApi) => void;
    verifyState.loadVerify.mockReturnValueOnce(
      new Promise<VerifyApi>((resolve) => {
        resolveWasm = resolve;
      }),
    );

    const { container } = render(<App />);

    click(container.querySelector('[data-testid="toggle-legacy-mode"]') as HTMLElement);
    const submitButton = container.querySelector('main button[type="submit"]') as HTMLButtonElement;
    expect(submitButton.disabled).toBe(true);
    expect(container.querySelector('[data-testid="wasm-status-badge"]')?.textContent).toContain(
      'carregando',
    );

    await act(async () => {
      resolveWasm(makeMockApi());
      await Promise.resolve();
    });

    expect(submitButton.disabled).toBe(false);
    expect(container.querySelector('[data-testid="wasm-status-badge"]')?.textContent).toContain(
      'pronto',
    );
  });

  it('formata bytes, contagens GGUF e mostra progresso + cartão desatualizado durante re-inspeção na aba GGUF', async () => {
    let resolveSecond!: (result: InspectionResult) => void;
    ggufState.inspectGgufModel
      .mockResolvedValueOnce({
        kind: 'inspected',
        inspection: {
          path: '/modelos/llama-3-8b-q4.gguf',
          digest_hex: 'a'.repeat(64),
          bytes: 4_638_564_680,
          header: {
            ok: true,
            magic_ok: true,
            version: 3,
            tensor_count: 12500,
            metadata_kv_count: null,
            available_bytes: 4_638_564_680,
            error: null,
          },
        },
      })
      .mockReturnValueOnce(
        new Promise<InspectionResult>((resolve) => {
          resolveSecond = resolve;
        }),
      );

    const { container } = render(<App />);
    await flushMicrotasks();

    click(container.querySelector('[data-testid="nav-gguf"]') as HTMLElement);

    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    const inspectForm = modelInput.closest('form');
    expect(inspectForm).not.toBeNull();

    setInputValue(modelInput, '/modelos/llama-3-8b-q4.gguf');
    act(() => {
      inspectForm?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushMicrotasks();

    const card = container.querySelector('[data-testid="gguf-inspection-report"]');
    expect(card).not.toBeNull();
    expect(card?.getAttribute('data-stale')).toBeNull();

    const text = normalizeSpaces(card?.textContent);
    expect(text).toContain('4,32 GiB (4.638.564.680 bytes)');
    expect(text).toContain('12.500');
    expect(text).toContain('ausente');

    // Editar caminho marca cartão anterior como desatualizado
    setInputValue(modelInput, '/modelos/outro.gguf');
    expect(card?.getAttribute('data-stale')).toBe('true');
    expect(card?.textContent).toContain('desatualizado');

    // Iniciar nova inspeção mostra spinner no botão, progressbar e mantém cartão dimmed
    act(() => {
      inspectForm?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    const inspectButton = inspectForm?.querySelector('button[type="submit"]') as HTMLButtonElement;
    expect(inspectButton.getAttribute('aria-busy')).toBe('true');
    expect(inspectButton.querySelector('.app-spinner')).not.toBeNull();
    expect(container.querySelector('[role="progressbar"]')).not.toBeNull();
    expect(card?.getAttribute('data-stale')).toBe('true');

    // Ao concluir, limpa progresso e desatualizado
    await act(async () => {
      resolveSecond({
        kind: 'inspected',
        inspection: {
          path: '/modelos/outro.gguf',
          digest_hex: 'b'.repeat(64),
          bytes: 2048,
          header: {
            ok: true,
            magic_ok: true,
            version: 3,
            tensor_count: 291,
            metadata_kv_count: 42,
            available_bytes: 2048,
            error: null,
          },
        },
      });
      await Promise.resolve();
    });

    expect(inspectButton.querySelector('.app-spinner')).toBeNull();
    expect(container.querySelector('[role="progressbar"]')).toBeNull();
    expect(card?.getAttribute('data-stale')).toBeNull();
    expect(normalizeSpaces(card?.textContent)).toContain('2,00 KiB (2.048 bytes)');
  });

  it('formata publishedAt em pt-BR com fallbacks e mostra estado desatualizado na gaveta de Atualizações', async () => {
    let resolveSecondCheck!: (result: UpdateCheck) => void;
    updaterState.checkForUpdate
      .mockResolvedValueOnce({
        kind: 'available',
        update: {
          updateAvailable: true,
          currentVersion: '0.2.3',
          version: '0.2.4',
          assetName: 'arkhe-0.2.4.tar.gz',
          assetKind: 'archive',
          publishedAt: '2026-12-10T14:30:00Z',
          notes: null,
        },
      })
      .mockReturnValueOnce(
        new Promise<UpdateCheck>((resolve) => {
          resolveSecondCheck = resolve;
        }),
      );

    const { container } = render(<App />);
    await flushMicrotasks();

    // Abrir gaveta de Atualizações pelo botão na barra superior
    const updatesTrigger = container.querySelector<HTMLButtonElement>(
      '[data-testid="updates-topbar-trigger"]',
    );
    expect(updatesTrigger).not.toBeNull();
    click(updatesTrigger as HTMLButtonElement);

    const updateButton = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-check-updates"]',
    ) as HTMLButtonElement;
    expect(updateButton).not.toBeNull();

    click(updateButton);
    await flushMicrotasks();

    const updateCard = container.querySelector('[data-testid="update-result-available"]');
    expect(updateCard).not.toBeNull();
    expect(updateCard?.textContent).not.toContain('2026-12-10T14:30:00Z');
    expect(updateCard?.textContent).toContain('2026');
    expect(updateCard?.getAttribute('data-stale')).toBeNull();

    // Segunda consulta mostra spinner, progressbar e marca resultado como desatualizado
    click(updateButton);
    expect(updateButton.getAttribute('aria-busy')).toBe('true');
    expect(updateButton.querySelector('.app-spinner')).not.toBeNull();
    expect(container.querySelector('[role="progressbar"]')).not.toBeNull();
    expect(updateCard?.getAttribute('data-stale')).toBe('true');
    expect(updateCard?.textContent).toContain('desatualizado');

    await act(async () => {
      resolveSecondCheck({
        kind: 'current',
        update: {
          updateAvailable: false,
          currentVersion: '0.2.4',
          version: '0.2.4',
          assetName: 'arkhe-0.2.4.tar.gz',
          assetKind: 'archive',
          publishedAt: null,
          notes: null,
        },
      });
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(updateButton.querySelector('.app-spinner')).toBeNull();
    expect(container.querySelector('[role="progressbar"]')).toBeNull();
    const currentCard = container.querySelector('[data-testid="update-result-current"]');
    expect(currentCard?.getAttribute('data-stale')).toBeNull();
    expect(currentCard?.textContent).toContain('não declarado');
  });
});
