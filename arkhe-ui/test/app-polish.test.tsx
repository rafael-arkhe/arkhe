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

vi.mock('../src/app/updater-adapter', () => ({
  DEFAULT_APP_VERSION: '0.1.0',
  updaterRuntimeAvailable: () => updaterState.updaterAvailable,
  checkForUpdate: () => updaterState.checkForUpdate(),
  installUpdate: vi.fn(),
}));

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

describe('App polish — transições de estado, progresso, formatação pt-BR e marca', () => {
  beforeEach(() => {
    verifyState.verifyAttestation.mockReset();
    verifyState.loadVerify.mockReset();
    verifyState.loadVerify.mockResolvedValue({
      verifyAttestation: (a: string, t: string) => verifyState.verifyAttestation(a, t),
      dispose: vi.fn(),
    } as unknown as VerifyApi);

    ggufState.nativeAvailable = true;
    ggufState.inspectGgufModel.mockReset();

    updaterState.updaterAvailable = true;
    updaterState.checkForUpdate.mockReset();
  });

  it('mostra spinner e barra indeterminada enquanto o verificador WASM carrega', async () => {
    let resolveWasm!: (api: VerifyApi) => void;
    verifyState.loadVerify.mockReturnValueOnce(
      new Promise<VerifyApi>((resolve) => {
        resolveWasm = resolve;
      }),
    );

    const { container } = render(<App />);

    click(container.querySelector('[data-testid="toggle-legacy-mode"]')!);

    const submitButton = container.querySelector('main button[type="submit"]') as HTMLButtonElement;
    expect(submitButton.getAttribute('aria-busy')).toBe('true');
    expect(submitButton.querySelector('.app-spinner')).not.toBeNull();
    expect(container.querySelector('[role="progressbar"]')).not.toBeNull();

    await act(async () => {
      resolveWasm({
        verifyAttestation: (a: string, t: string) => verifyState.verifyAttestation(a, t),
        dispose: vi.fn(),
      } as unknown as VerifyApi);
      await Promise.resolve();
    });

    expect(submitButton.getAttribute('aria-busy')).toBe('false');
    expect(submitButton.querySelector('.app-spinner')).toBeNull();
    expect(container.querySelector('[role="progressbar"]')).toBeNull();
  });

  it('marca ReportCard como desatualizado ao editar attestationJson ou trustRootJson', async () => {
    verifyState.verifyAttestation.mockResolvedValue({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    });

    const { container } = render(<App />);
    await flushMicrotasks();

    click(container.querySelector('[data-testid="toggle-legacy-mode"]')!);

    const manualToggle = Array.from(container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Editar JSON manualmente'),
    );
    if (manualToggle) click(manualToggle);
    const trustRootToggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="trust-root-manual-toggle"]',
    );
    if (trustRootToggle) click(trustRootToggle);

    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    const trustRootInput = container.querySelector('#trust-root') as HTMLTextAreaElement;
    const verifyForm = attestationInput.closest('form');
    expect(verifyForm).not.toBeNull();

    setInputValue(attestationInput, '{"v":1}');
    setInputValue(trustRootInput, '["aa"]');
    act(() => {
      verifyForm?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushMicrotasks();

    const reportCard = container.querySelector('.app-result-card');
    expect(reportCard).not.toBeNull();
    expect(reportCard?.getAttribute('data-stale')).toBeNull();
    expect(reportCard?.textContent).not.toContain('desatualizado');

    // Editar attestationJson marca imediatamente como desatualizado
    setInputValue(attestationInput, '{"v":2}');
    expect(reportCard?.getAttribute('data-stale')).toBe('true');
    expect(reportCard?.classList.contains('app-result-card--stale')).toBe(true);
    expect(reportCard?.textContent).toContain('desatualizado');

    // Nova verificação limpa o estado desatualizado
    act(() => {
      verifyForm?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushMicrotasks();
    expect(reportCard?.getAttribute('data-stale')).toBeNull();

    // Editar trustRootJson também marca como desatualizado
    setInputValue(trustRootInput, '["bb"]');
    expect(reportCard?.getAttribute('data-stale')).toBe('true');
    expect(reportCard?.textContent).toContain('desatualizado');
  });

  it('formata bytes, contagens GGUF e mostra progresso + cartão desatualizado durante re-inspecção', async () => {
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

    click(container.querySelector('[data-testid="nav-gguf"]')!);

    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    const inspectForm = modelInput.closest('form');
    expect(inspectForm).not.toBeNull();

    setInputValue(modelInput, '/modelos/llama-3-8b-q4.gguf');
    act(() => {
      inspectForm?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await flushMicrotasks();

    const card = container.querySelector('.app-result-card');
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

    // Iniciar nova inspecção mostra spinner no botão, progressbar e mantém cartão dimmed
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

  it('formata publishedAt em pt-BR com fallbacks e mostra estado desatualizado durante verificação de atualizações', async () => {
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

    click(container.querySelector('[data-testid="nav-updates"]')!);

    const updateButton = [...container.querySelectorAll('button')].find((btn) =>
      btn.textContent?.includes('Procurar atualizações'),
    ) as HTMLButtonElement;
    expect(updateButton).toBeDefined();

    click(updateButton);
    await flushMicrotasks();

    const updateCard = container.querySelector('.app-result-card');
    expect(updateCard).not.toBeNull();
    expect(updateCard?.textContent).not.toContain('2026-12-10T14:30:00Z');
    expect(updateCard?.textContent).toContain('2026');
    expect(updateCard?.getAttribute('data-stale')).toBeNull();

    // Segunda consulta mostra spinner, progressbar e marca UpdateResultCard como desatualizado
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
    const updatedCard = container.querySelector('.app-result-card');
    expect(updatedCard?.getAttribute('data-stale')).toBeNull();
    expect(updatedCard?.textContent).toContain('não declarado');
  });
});
