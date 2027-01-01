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
  pickGgufModelFile: vi.fn(),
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
  pickGgufModelFile: () => ggufState.pickGgufModelFile(),
  subscribeGgufFileDrop: () => () => {},
}));

vi.mock('../src/app/updater-adapter', () => ({
  updaterRuntimeAvailable: () => updaterState.updaterAvailable,
  checkForUpdate: () => updaterState.checkForUpdate(),
  installUpdate: vi.fn(),
}));

import { DesktopApp } from '../src/app/DesktopApp';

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

function normalizeSpaces(value: string | null | undefined): string {
  return (value ?? '').replace(/\u00a0|\u202f/g, ' ');
}

describe('App polish — transições de estado, progresso, formatação pt-BR e marca', () => {
  beforeEach(() => {
    window.localStorage.clear();
    verifyState.verifyAttestation.mockReset();
    verifyState.loadVerify.mockReset();
    verifyState.loadVerify.mockResolvedValue({
      verifyAttestation: (a, t) => verifyState.verifyAttestation(a, t),
      validateTrustRoot: vi.fn(),
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
      dispose: vi.fn(),
    });

    ggufState.nativeAvailable = true;
    ggufState.inspectGgufModel.mockReset();
    ggufState.pickGgufModelFile.mockReset();
    ggufState.pickGgufModelFile.mockResolvedValue({ kind: 'cancelled' });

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

    const { container } = render(<DesktopApp />);
    await activateTabAndWait(container, 'nav-tab-legacy-json', 'button[type="submit"]');

    const submitButton = container.querySelector('button[type="submit"]') as HTMLButtonElement;
    expect(submitButton.getAttribute('aria-busy')).toBe('true');
    expect(submitButton.querySelector('.app-spinner')).not.toBeNull();
    expect(container.querySelector('[role="progressbar"]')).not.toBeNull();

    await act(async () => {
      resolveWasm({
        verifyAttestation: (a, t) => verifyState.verifyAttestation(a, t),
        validateTrustRoot: vi.fn(),
        verifyOvbBundle: vi.fn(),
        tamperOvbReceiptByte: vi.fn(),
        dispose: vi.fn(),
      });
      await Promise.resolve();
    });

    expect(submitButton.getAttribute('aria-busy')).toBe('false');
    expect(submitButton.querySelector('.app-spinner')).toBeNull();
    expect(container.querySelector('[role="progressbar"]')).toBeNull();
  });

  it('marca ReportCard como desatualizado ao editar attestationJson ou trocar perfil de raiz de confiança', async () => {
    verifyState.verifyAttestation.mockResolvedValue({
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    });

    const { container } = render(<DesktopApp />);
    await flushMicrotasks();
    await activateTabAndWait(container, 'nav-tab-legacy-json', '#attestation');

    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    const verifyForm = attestationInput.closest('form');
    expect(verifyForm).not.toBeNull();

    setInputValue(attestationInput, '{"v":1}');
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

    // Alterar o perfil ativo de trust root também marca o relatório legado como desatualizado
    await activateTabAndWait(
      container,
      'nav-tab-trust-roots',
      '[data-testid="trust-root-profile-select"]',
    );
    const select = container.querySelector(
      '[data-testid="trust-root-profile-select"]',
    ) as HTMLSelectElement;
    act(() => {
      select.value = 'dev-local';
      select.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await activateTabAndWait(container, 'nav-tab-legacy-json', '.app-result-card');

    const updatedCard = container.querySelector('.app-result-card');
    expect(updatedCard?.getAttribute('data-stale')).toBe('true');
    expect(updatedCard?.textContent).toContain('desatualizado');
  });

  it('formata bytes e contagens GGUF no GgufWorkbenchView dentro do VerifierShell', async () => {
    ggufState.pickGgufModelFile.mockResolvedValueOnce({
      kind: 'selected',
      selection: {
        handle: 'gguf-handle-llama',
        display_name: 'llama-3-8b-q4.gguf',
      },
    });
    ggufState.inspectGgufModel.mockResolvedValueOnce({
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
    });

    const { container } = render(<DesktopApp />);
    await flushMicrotasks();
    await activateTabAndWait(container, 'nav-tab-gguf', '[data-testid="btn-inspect-gguf"]');

    click(container.querySelector('[data-testid="btn-inspect-gguf"]') as HTMLButtonElement);
    await flushMicrotasks();

    const overview = container.querySelector('[data-testid="gguf-panel-overview"]');
    expect(overview).not.toBeNull();

    const text = normalizeSpaces(overview?.textContent);
    expect(text).toContain('4.32 GiB');
    expect(text).toContain('12.500');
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

    const { container } = render(<DesktopApp />);
    await flushMicrotasks();
    await activateTabAndWait(container, 'nav-tab-updates', '[data-testid="btn-check-updates"]');

    const updateButton = container.querySelector(
      '[data-testid="btn-check-updates"]',
    ) as HTMLButtonElement;
    expect(updateButton).not.toBeNull();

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

    const settledCard = container.querySelector('.app-result-card');
    expect(updateButton.querySelector('.app-spinner')).toBeNull();
    expect(container.querySelector('[role="progressbar"]')).toBeNull();
    expect(settledCard?.getAttribute('data-stale')).toBeNull();
    expect(settledCard?.textContent).toContain('não declarado');
  });
});
