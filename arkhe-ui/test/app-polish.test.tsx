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
  pickGgufModelFile: () => Promise.resolve({ kind: 'cancelled' }),
  subscribeGgufFileDrop: () => () => {},
}));

vi.mock('../src/app/updater-adapter', () => ({
  updaterRuntimeAvailable: () => updaterState.updaterAvailable,
  checkForUpdate: () => updaterState.checkForUpdate(),
  installUpdate: vi.fn(),
}));

import { DesktopApp } from '../src/app/DesktopApp';
import { DEV_LOCAL_PRESET_ID } from '../src/app/trust-root-store';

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

    click(await waitForSelector<HTMLElement>(container, '[data-testid="nav-tab-legacy-json"]'));
    const submitButton = await waitForSelector<HTMLButtonElement>(
      container,
      'button[type="submit"]',
    );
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

  it('marca ReportCard como desatualizado ao editar attestationJson ou trocar a raiz de confiança', async () => {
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

    click(await waitForSelector<HTMLElement>(container, '[data-testid="nav-tab-legacy-json"]'));
    const attestationInput = await waitForSelector<HTMLTextAreaElement>(container, '#attestation');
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

    // Trocar a raiz de confiança ativa via TrustRootDrawer também marca como desatualizado
    click(
      await waitForSelector<HTMLElement>(container, '[data-testid="trust-root-topbar-trigger"]'),
    );
    click(
      await waitForSelector<HTMLElement>(
        container,
        `[data-testid="trust-root-use-${DEV_LOCAL_PRESET_ID}"]`,
      ),
    );
    click(await waitForSelector<HTMLElement>(container, '[data-testid="trust-root-drawer-close"]'));
    await flushMicrotasks();

    expect(reportCard?.getAttribute('data-stale')).toBe('true');
    expect(reportCard?.textContent).toContain('desatualizado');
  });

  it('formata publishedAt em pt-BR com fallbacks e mostra progresso durante re-verificação de atualizações', async () => {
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

    click(await waitForSelector<HTMLElement>(container, '[data-testid="nav-tab-updates"]'));
    const updateButton = await waitForSelector<HTMLButtonElement>(
      container,
      '[data-testid="btn-check-updates"]',
    );

    click(updateButton);
    await flushMicrotasks();

    const availableCard = await waitForSelector<HTMLElement>(
      container,
      '[data-testid="update-result-available"]',
    );
    const publishedAtEl = availableCard.querySelector('[data-testid="update-fact-published-at"]');
    expect(publishedAtEl?.textContent).not.toContain('2026-12-10T14:30:00Z');
    expect(publishedAtEl?.textContent).toContain('2026');

    // Segunda consulta mostra estado ocupado no botão
    click(updateButton);
    expect(updateButton.getAttribute('aria-busy')).toBe('true');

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

    const currentCard = await waitForSelector<HTMLElement>(
      container,
      '[data-testid="update-result-current"]',
    );
    expect(updateButton.getAttribute('aria-busy')).not.toBe('true');
    expect(currentCard.textContent).toContain('não declarado');
  });
});
