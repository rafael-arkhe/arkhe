import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type {
  FilePickResult,
  GgufFileDropHandlers,
  InspectionResult,
  ModelAttestationResult,
} from '../src/app/gguf-adapter';
import type { UpdateCheck } from '../src/app/updater-adapter';
import type { AttestationReport, VerifyApi } from '../src/app/verify-adapter';
import { cleanupAll, click, render } from './render';

const loadVerifyMock = vi.fn<() => Promise<VerifyApi>>();
const nativeInspectionAvailableMock = vi.fn<() => boolean>();
const inspectGgufModelMock = vi.fn<(path: string) => Promise<InspectionResult>>();
const pickGgufModelFileMock = vi.fn<() => Promise<FilePickResult>>();
const subscribeGgufFileDropMock = vi.fn<(handlers: GgufFileDropHandlers) => () => void>();
const verifyModelAttestationMock =
  vi.fn<(path: string, att: string, tr: string) => Promise<ModelAttestationResult>>();
const updaterRuntimeAvailableMock = vi.fn<() => boolean>();
const checkForUpdateMock = vi.fn<() => Promise<UpdateCheck>>();

vi.mock('../src/app/verify-adapter', () => ({
  loadVerify: () => loadVerifyMock(),
}));

vi.mock('../src/app/gguf-adapter', () => ({
  nativeInspectionAvailable: () => nativeInspectionAvailableMock(),
  inspectGgufModel: (path: string) => inspectGgufModelMock(path),
  pickGgufModelFile: () => pickGgufModelFileMock(),
  subscribeGgufFileDrop: (handlers: GgufFileDropHandlers) => subscribeGgufFileDropMock(handlers),
  verifyModelAttestation: (path: string, att: string, tr: string) =>
    verifyModelAttestationMock(path, att, tr),
}));

vi.mock('../src/app/updater-adapter', () => ({
  updaterRuntimeAvailable: () => updaterRuntimeAvailableMock(),
  checkForUpdate: () => checkForUpdateMock(),
}));

import { App } from '../src/app/App';

function createDeferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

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

function submitForm(form: HTMLFormElement): void {
  act(() => {
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  });
}

async function flushMicrotasks(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

describe('App accessibility — live regions, aria-busy, capability gating, and focusable failure details', () => {
  beforeEach(() => {
    loadVerifyMock.mockReset();
    nativeInspectionAvailableMock.mockReset();
    inspectGgufModelMock.mockReset();
    pickGgufModelFileMock.mockReset();
    subscribeGgufFileDropMock.mockReset();
    subscribeGgufFileDropMock.mockReturnValue(() => {});
    verifyModelAttestationMock.mockReset();
    updaterRuntimeAvailableMock.mockReset();
    checkForUpdateMock.mockReset();

    nativeInspectionAvailableMock.mockReturnValue(true);
    updaterRuntimeAvailableMock.mockReturnValue(true);
  });

  it('mantém a região live do WasmStatusBadge montada nas transições loading -> ready e loading -> failed', async () => {
    const readyDeferred = createDeferred<VerifyApi>();
    loadVerifyMock.mockReturnValueOnce(readyDeferred.promise);

    const { container } = render(<App />);
    const badgeRow = container.querySelector('.app__badge-row');
    expect(badgeRow).not.toBeNull();
    expect(badgeRow!.getAttribute('role')).toBe('status');
    expect(badgeRow!.getAttribute('aria-live')).toBe('polite');
    expect(badgeRow!.getAttribute('aria-atomic')).toBe('true');
    expect(badgeRow!.textContent).toContain('Verificador local: a carregar');

    await act(async () => {
      readyDeferred.resolve({
        verifyAttestation: async () => ({
          ok: true,
          sha256: true,
          signature: true,
          inclusion: true,
          quorum: true,
          error: null,
        }),
        dispose: vi.fn(),
      });
      await readyDeferred.promise;
    });

    expect(container.querySelector('.app__badge-row')).toBe(badgeRow);
    expect(badgeRow!.textContent).toContain('Verificador local: pronto');

    const failedDeferred = createDeferred<VerifyApi>();
    loadVerifyMock.mockReturnValueOnce(failedDeferred.promise);

    const second = render(<App />);
    const secondBadgeRow = second.container.querySelector('.app__badge-row')!;
    expect(secondBadgeRow.getAttribute('role')).toBe('status');
    expect(secondBadgeRow.getAttribute('aria-live')).toBe('polite');
    expect(secondBadgeRow.getAttribute('aria-atomic')).toBe('true');

    await act(async () => {
      failedDeferred.reject(new Error('wasm load failed'));
      await failedDeferred.promise.catch(() => {});
    });

    expect(second.container.querySelector('.app__badge-row')).toBe(secondBadgeRow);
    expect(secondBadgeRow.textContent).toContain('Verificador local: indisponível');

    const alertCard = second.container.querySelector('[role="alert"]');
    expect(alertCard).not.toBeNull();
    expect(alertCard!.textContent).toContain('Não foi possível carregar o verificador local');
    const trigger = alertCard!.querySelector<HTMLButtonElement>('.app-tech-details__trigger');
    expect(trigger).not.toBeNull();
    expect(trigger!.getAttribute('aria-expanded')).toBe('false');
    const panel = alertCard!.querySelector<HTMLDivElement>('.app-tech-details__panel');
    expect(panel!.hidden).toBe(true);
    click(trigger!);
    expect(trigger!.getAttribute('aria-expanded')).toBe('true');
    expect(panel!.hidden).toBe(false);
    const detail = alertCard!.querySelector<HTMLPreElement>('pre.app-failure__detail');
    expect(detail).not.toBeNull();
    expect(detail!.textContent).toBe('wasm load failed');
    const retryButton = Array.from(alertCard!.querySelectorAll('button')).find((button) =>
      button.textContent?.includes('Tentar novamente'),
    );
    expect(retryButton).toBeDefined();
  });

  it('mostra erro do WASM focável e permite recuperar com Tentar novamente', async () => {
    const firstAttempt = createDeferred<VerifyApi>();
    const secondAttempt = createDeferred<VerifyApi>();
    loadVerifyMock
      .mockReturnValueOnce(firstAttempt.promise)
      .mockReturnValueOnce(secondAttempt.promise);

    const { container } = render(<App />);
    const attestationForm = container.querySelector('main form') as HTMLFormElement;
    const badgeRow = container.querySelector('.app__badge-row')!;
    const wasmHint = container.querySelector(
      'main span.app__hint[role="status"][aria-live="polite"]',
    )!;

    expect(loadVerifyMock).toHaveBeenCalledTimes(1);
    expect(attestationForm.getAttribute('aria-busy')).toBe('true');

    await act(async () => {
      firstAttempt.reject(new Error('Failed to fetch arkhe_verify_wasm_bg.wasm (HTTP 404)'));
      await firstAttempt.promise.catch(() => {});
    });

    expect(attestationForm.getAttribute('aria-busy')).toBe('false');
    expect(badgeRow.textContent).toContain('Verificador local: indisponível');

    const alertCard = container.querySelector('[role="alert"]');
    expect(alertCard).not.toBeNull();
    expect(alertCard!.textContent).toContain('Não foi possível carregar o verificador local');

    const trigger = alertCard!.querySelector<HTMLButtonElement>('.app-tech-details__trigger')!;
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
    click(trigger);
    expect(trigger.getAttribute('aria-expanded')).toBe('true');

    const detail = alertCard!.querySelector<HTMLPreElement>('pre.app-failure__detail')!;
    expect(detail.textContent).toBe('Failed to fetch arkhe_verify_wasm_bg.wasm (HTTP 404)');
    expect(detail.getAttribute('tabindex')).toBe('0');
    expect(detail.getAttribute('role')).toBe('region');
    expect(detail.getAttribute('aria-label')).toContain('Detalhes técnicos');
    detail.focus();
    expect(document.activeElement).toBe(detail);

    const retryButton = Array.from(alertCard!.querySelectorAll('button')).find((button) =>
      button.textContent?.includes('Tentar novamente'),
    ) as HTMLButtonElement;
    expect(retryButton).toBeDefined();

    // Tentar novamente volta para o estado loading com aria-busy="true"
    click(retryButton);

    expect(loadVerifyMock).toHaveBeenCalledTimes(2);
    expect(container.querySelector('[role="alert"]')).toBeNull();
    expect(attestationForm.getAttribute('aria-busy')).toBe('true');
    expect(badgeRow.textContent).toContain('Verificador local: a carregar');
    expect(wasmHint.textContent).toBe('A carregar o verificador local…');

    // Segunda tentativa resolve -> volta para ready e habilita verificação
    await act(async () => {
      secondAttempt.resolve({
        verifyAttestation: async () => ({
          ok: true,
          sha256: true,
          signature: true,
          inclusion: true,
          quorum: true,
          error: null,
        }),
        dispose: vi.fn(),
      });
      await secondAttempt.promise;
    });

    expect(attestationForm.getAttribute('aria-busy')).toBe('false');
    expect(badgeRow.textContent).toContain('Verificador local: pronto');
    expect(wasmHint.textContent).toBe('');
    expect(container.querySelector('[role="alert"]')).toBeNull();

    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    const verifyButton = attestationForm.querySelector(
      'button[type="submit"]',
    ) as HTMLButtonElement;
    setInputValue(attestationInput, '{"ok":true}');
    expect(verifyButton.disabled).toBe(false);
  });

  it('usa mensagem de recurso em português quando loadVerify rejeita com erro vazio ou não-Error', async () => {
    const emptyErrorAttempt = createDeferred<VerifyApi>();
    const nonErrorAttempt = createDeferred<VerifyApi>();
    loadVerifyMock
      .mockReturnValueOnce(emptyErrorAttempt.promise)
      .mockReturnValueOnce(nonErrorAttempt.promise);

    const { container } = render(<App />);

    await act(async () => {
      emptyErrorAttempt.reject(new Error('   '));
      await emptyErrorAttempt.promise.catch(() => {});
    });

    const detail = container.querySelector<HTMLPreElement>(
      '[role="alert"] pre.app-failure__detail',
    );
    expect(detail).not.toBeNull();
    expect(detail!.textContent).toBe('Sem detalhes técnicos adicionais.');

    const retryButton = Array.from(container.querySelectorAll('[role="alert"] button')).find(
      (button) => button.textContent?.includes('Tentar novamente'),
    ) as HTMLButtonElement;
    click(retryButton);

    await act(async () => {
      nonErrorAttempt.reject('falha de rede sem Error');
      await nonErrorAttempt.promise.catch(() => {});
    });

    const secondDetail = container.querySelector<HTMLPreElement>(
      '[role="alert"] pre.app-failure__detail',
    );
    expect(secondDetail).not.toBeNull();
    expect(secondDetail!.textContent).toBe('falha de rede sem Error');
  });

  it('mantém os hints de carregamento montados como regiões live e actualiza aria-busy em cada fluxo', async () => {
    const wasmDeferred = createDeferred<VerifyApi>();
    const inspectDeferred = createDeferred<InspectionResult>();
    const updateDeferred = createDeferred<UpdateCheck>();

    loadVerifyMock.mockReturnValueOnce(wasmDeferred.promise);
    inspectGgufModelMock.mockReturnValueOnce(inspectDeferred.promise);
    checkForUpdateMock.mockReturnValueOnce(updateDeferred.promise);

    const { container } = render(<App />);

    // Fluxo 1: Verificação
    const attestationForm = container.querySelector('main form') as HTMLFormElement;
    const wasmHint = container.querySelector(
      'main span.app__hint[role="status"][aria-live="polite"]',
    )!;
    expect(attestationForm.getAttribute('aria-busy')).toBe('true');
    expect(wasmHint.textContent).toBe('A carregar o verificador local…');

    const verifyDeferred = createDeferred<AttestationReport>();
    await act(async () => {
      wasmDeferred.resolve({
        verifyAttestation: () => verifyDeferred.promise,
        dispose: vi.fn(),
      });
      await wasmDeferred.promise;
    });

    expect(attestationForm.getAttribute('aria-busy')).toBe('false');
    expect(wasmHint.isConnected).toBe(true);
    expect(wasmHint.textContent).toBe('');

    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    const verifyButton = attestationForm.querySelector(
      'button[type="submit"]',
    ) as HTMLButtonElement;
    setInputValue(attestationInput, '{"ok":true}');
    submitForm(attestationForm);

    expect(attestationForm.getAttribute('aria-busy')).toBe('true');
    expect(verifyButton.disabled).toBe(true);
    expect(wasmHint.textContent).toBe('A verificar a atestação…');

    await act(async () => {
      verifyDeferred.resolve({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      });
      await verifyDeferred.promise;
    });

    expect(attestationForm.getAttribute('aria-busy')).toBe('false');
    expect(verifyButton.disabled).toBe(false);
    expect(wasmHint.textContent).toBe('');

    // Fluxo 2: Modelo GGUF
    click(container.querySelector('[data-testid="nav-gguf"]')!);
    const ggufForm = container.querySelector('main form') as HTMLFormElement;
    const ggufHint = container.querySelector(
      'main span.app__hint[role="status"][aria-live="polite"]',
    )!;
    expect(ggufForm.getAttribute('aria-busy')).toBe('false');
    expect(ggufHint.textContent).toBe('');

    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    setInputValue(modelInput, '/modelos/teste.gguf');
    submitForm(ggufForm);

    expect(ggufForm.getAttribute('aria-busy')).toBe('true');
    expect(ggufHint.textContent).toBe('A ler o ficheiro…');

    await act(async () => {
      inspectDeferred.resolve({ kind: 'unavailable' });
      await inspectDeferred.promise;
    });

    expect(ggufForm.getAttribute('aria-busy')).toBe('false');
    expect(ggufHint.isConnected).toBe(true);
    expect(ggufHint.textContent).toBe('');

    // Fluxo 3: Actualizações
    click(container.querySelector('[data-testid="nav-updates"]')!);
    const updateButton = Array.from(container.querySelectorAll('main button')).find((button) =>
      button.textContent?.includes('Procurar actualizações'),
    ) as HTMLButtonElement;
    const updateHint = container.querySelector(
      'main span.app__hint[role="status"][aria-live="polite"]',
    )!;
    expect(updateButton.getAttribute('aria-busy')).toBe('false');
    expect(updateHint.textContent).toBe('');

    click(updateButton);

    expect(updateButton.getAttribute('aria-busy')).toBe('true');
    expect(updateHint.textContent).toBe('A verificar actualizações…');

    await act(async () => {
      updateDeferred.resolve({ kind: 'no-release' });
      await updateDeferred.promise;
    });

    expect(updateButton.getAttribute('aria-busy')).toBe('false');
    expect(updateHint.isConnected).toBe(true);
    expect(updateHint.textContent).toBe('');
  });

  it('torna os blocos .app-failure__detail focáveis por teclado com role="region" e aria-label nos três fluxos', async () => {
    const verifyAttestation = vi.fn(async () => {
      throw new Error(`erro-attestation: ${'x'.repeat(160)}`);
    });
    loadVerifyMock.mockResolvedValueOnce({ verifyAttestation, dispose: vi.fn() });
    inspectGgufModelMock.mockResolvedValueOnce({
      kind: 'failed',
      message: `erro-gguf: ${'y'.repeat(160)}`,
    });
    checkForUpdateMock.mockResolvedValueOnce({
      kind: 'failed',
      message: `erro-updater: ${'z'.repeat(160)}`,
    });

    const { container } = render(<App />);
    await flushMicrotasks();

    // 1. Falha de atestação
    const attestationForm = container.querySelector('main form') as HTMLFormElement;
    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    setInputValue(attestationInput, '{"broken":true}');
    submitForm(attestationForm);
    await flushMicrotasks();

    const verifyTrigger = container.querySelector<HTMLButtonElement>('.app-tech-details__trigger')!;
    expect(verifyTrigger.getAttribute('aria-expanded')).toBe('false');
    click(verifyTrigger);
    const verifyDetail = container.querySelector<HTMLPreElement>('pre.app-failure__detail')!;
    expect(verifyDetail.textContent).toContain('erro-attestation:');
    expect(verifyDetail.getAttribute('tabindex')).toBe('0');
    expect(verifyDetail.getAttribute('role')).toBe('region');
    expect(verifyDetail.getAttribute('aria-label')).toContain('Detalhes técnicos');
    verifyDetail.focus();
    expect(document.activeElement).toBe(verifyDetail);

    // 2. Falha de inspecção GGUF
    click(container.querySelector('[data-testid="nav-gguf"]')!);
    const ggufForm = container.querySelector('main form') as HTMLFormElement;
    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    setInputValue(modelInput, '/modelos/inexistente.gguf');
    submitForm(ggufForm);
    await flushMicrotasks();

    const ggufTrigger = container.querySelector<HTMLButtonElement>('.app-tech-details__trigger')!;
    click(ggufTrigger);
    const ggufDetail = container.querySelector<HTMLPreElement>('pre.app-failure__detail')!;
    expect(ggufDetail.textContent).toContain('erro-gguf:');
    expect(ggufDetail.getAttribute('tabindex')).toBe('0');
    expect(ggufDetail.getAttribute('role')).toBe('region');
    ggufDetail.focus();
    expect(document.activeElement).toBe(ggufDetail);

    // 3. Falha de consulta de actualizações
    click(container.querySelector('[data-testid="nav-updates"]')!);
    const updateButton = Array.from(container.querySelectorAll('main button')).find((button) =>
      button.textContent?.includes('Procurar actualizações'),
    ) as HTMLButtonElement;
    click(updateButton);
    await flushMicrotasks();

    const updateTrigger = container.querySelector<HTMLButtonElement>('.app-tech-details__trigger')!;
    click(updateTrigger);
    const updateDetail = container.querySelector<HTMLPreElement>('pre.app-failure__detail')!;
    expect(updateDetail.textContent).toContain('erro-updater:');
    expect(updateDetail.getAttribute('tabindex')).toBe('0');
    expect(updateDetail.getAttribute('role')).toBe('region');
    expect(updateDetail.getAttribute('aria-label')).toContain('Detalhes técnicos');
    updateDetail.focus();
    expect(document.activeElement).toBe(updateDetail);
  });

  it('pré-monta as regiões live de resultado em <main>, anuncia resumos concisos e não coloca role="status" nos cartões externos', async () => {
    const verifyAttestation = vi
      .fn<(a: string, t: string) => Promise<AttestationReport>>()
      .mockResolvedValueOnce({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      })
      .mockResolvedValueOnce({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      })
      .mockResolvedValueOnce({
        ok: false,
        sha256: true,
        signature: false,
        inclusion: true,
        quorum: true,
        error: 'assinatura inválida',
      })
      .mockResolvedValueOnce({
        ok: false,
        sha256: false,
        signature: false,
        inclusion: false,
        quorum: false,
        error: 'json inválido',
      })
      .mockRejectedValueOnce(new Error('erro de parse'));

    loadVerifyMock.mockResolvedValueOnce({ verifyAttestation, dispose: vi.fn() });

    const firstInspectDeferred = createDeferred<InspectionResult>();
    const secondInspectDeferred = createDeferred<InspectionResult>();
    inspectGgufModelMock
      .mockReturnValueOnce(firstInspectDeferred.promise)
      .mockReturnValueOnce(secondInspectDeferred.promise)
      .mockResolvedValueOnce({ kind: 'unavailable' })
      .mockResolvedValueOnce({ kind: 'failed', message: 'ENOENT' });

    const firstUpdateDeferred = createDeferred<UpdateCheck>();
    const secondUpdateDeferred = createDeferred<UpdateCheck>();
    checkForUpdateMock
      .mockReturnValueOnce(firstUpdateDeferred.promise)
      .mockReturnValueOnce(secondUpdateDeferred.promise)
      .mockResolvedValueOnce({ kind: 'unavailable' })
      .mockResolvedValueOnce({ kind: 'no-release' })
      .mockResolvedValueOnce({ kind: 'failed', message: 'relays indisponíveis' });

    const { container } = render(<App />);

    const main = container.querySelector('main')!;
    const resultLiveRegions = Array.from(
      main.querySelectorAll<HTMLDivElement>(
        'div.app__sr-only[role="status"][aria-live="polite"][aria-atomic="true"]',
      ),
    );
    expect(resultLiveRegions).toHaveLength(3);
    const [reportLive, inspectionLive, updateLive] = resultLiveRegions;
    expect(reportLive.textContent).toBe('');
    expect(inspectionLive.textContent).toBe('');
    expect(updateLive.textContent).toBe('');

    await flushMicrotasks();

    const attestationForm = container.querySelector('main form') as HTMLFormElement;
    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    const trustRootInput = container.querySelector('#trust-root') as HTMLTextAreaElement;

    setInputValue(attestationInput, '{"ok":true}');
    setInputValue(trustRootInput, '["abcd"]');

    submitForm(attestationForm);
    await flushMicrotasks();
    expect(container.textContent).toContain('Verificada');
    expect(reportLive.textContent).toContain('Resultado: Verificada.');
    const firstReportSpan = reportLive.firstElementChild;
    expect(firstReportSpan).not.toBeNull();

    submitForm(attestationForm);
    await flushMicrotasks();
    expect(reportLive.firstElementChild).not.toBe(firstReportSpan);
    expect(reportLive.textContent).toContain('Resultado: Verificada.');

    submitForm(attestationForm);
    await flushMicrotasks();
    expect(container.textContent).toContain('Parcial');
    expect(reportLive.textContent).toContain('Resultado: Parcial.');

    submitForm(attestationForm);
    await flushMicrotasks();
    expect(container.textContent).toContain('Rejeitada');
    expect(reportLive.textContent).toContain('Resultado: Rejeitada.');

    const reportHeading = Array.from(container.querySelectorAll('h2')).find(
      (heading) => heading.textContent === 'Resultado',
    )!;
    expect(reportHeading.closest('[role="status"], [aria-live]')).toBeNull();

    submitForm(attestationForm);
    await flushMicrotasks();
    expect(reportLive.textContent).toBe('');
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Não foi possível verificar a atestação',
    );

    // GGUF view
    click(container.querySelector('[data-testid="nav-gguf"]')!);
    const ggufForm = container.querySelector('main form') as HTMLFormElement;
    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    setInputValue(modelInput, '/modelos/valido.gguf');
    submitForm(ggufForm);
    expect(inspectionLive.textContent).toBe('');

    await act(async () => {
      firstInspectDeferred.resolve({
        kind: 'inspected',
        inspection: {
          path: '/modelos/valido.gguf',
          bytes: 4096,
          digest_hex: 'a'.repeat(64),
          header: {
            ok: true,
            magic_ok: true,
            available_bytes: 24,
            version: 3,
            tensor_count: 12,
            metadata_kv_count: 8,
            error: null,
          },
        },
      });
      await firstInspectDeferred.promise;
    });
    expect(inspectionLive.textContent).toBe('Inspecção do modelo: cabeçalho GGUF válido.');

    setInputValue(modelInput, '/modelos/truncado.gguf');
    submitForm(ggufForm);
    expect(inspectionLive.textContent).toBe('');

    await act(async () => {
      secondInspectDeferred.resolve({
        kind: 'inspected',
        inspection: {
          path: '/modelos/truncado.gguf',
          bytes: 4,
          digest_hex: 'b'.repeat(64),
          header: {
            ok: false,
            magic_ok: false,
            available_bytes: 4,
            version: null,
            tensor_count: null,
            metadata_kv_count: null,
            error: 'magic inválido',
          },
        },
      });
      await secondInspectDeferred.promise;
    });
    expect(inspectionLive.textContent).toBe('Inspecção do modelo: cabeçalho recusado.');

    submitForm(ggufForm);
    await flushMicrotasks();
    expect(inspectionLive.textContent).toBe('Inspecção indisponível no navegador.');

    submitForm(ggufForm);
    await flushMicrotasks();
    expect(inspectionLive.textContent).toBe('');

    // Updates view
    click(container.querySelector('[data-testid="nav-updates"]')!);
    const updateButton = Array.from(container.querySelectorAll('main button')).find((button) =>
      button.textContent?.includes('Procurar actualizações'),
    ) as HTMLButtonElement;
    click(updateButton);
    expect(updateLive.textContent).toBe('');

    await act(async () => {
      firstUpdateDeferred.resolve({
        kind: 'available',
        update: {
          currentVersion: '0.1.0',
          version: '0.2.0',
          assetName: 'arkhe-linux.AppImage',
          assetKind: 'appimage',
          notes: 'correcções de acessibilidade',
          publishedAt: '2026-12-01T00:00:00Z',
          updateAvailable: true,
        },
      });
      await firstUpdateDeferred.promise;
    });
    expect(updateLive.textContent).toContain('Actualização disponível: versão 0.2.0.');

    click(updateButton);
    expect(updateLive.textContent).toBe('');

    await act(async () => {
      secondUpdateDeferred.resolve({
        kind: 'current',
        update: {
          currentVersion: '0.2.0',
          version: '0.2.0',
          assetName: 'arkhe-linux.AppImage',
          assetKind: 'appimage',
          notes: null,
          publishedAt: null,
          updateAvailable: false,
        },
      });
      await secondUpdateDeferred.promise;
    });
    expect(updateLive.textContent).toContain('Aplicação actualizada: já actualizada.');

    click(updateButton);
    await flushMicrotasks();
    expect(updateLive.textContent).toBe('Consulta indisponível no navegador.');

    click(updateButton);
    await flushMicrotasks();
    expect(updateLive.textContent).toBe('Nenhuma versão publicada.');

    click(updateButton);
    await flushMicrotasks();
    expect(updateLive.textContent).toBe('');
  });

  it('em modo navegador oculta fluxos desktop, omite npm run tauri:dev e mostra nota concisa role="note"', () => {
    nativeInspectionAvailableMock.mockReturnValueOnce(false);
    updaterRuntimeAvailableMock.mockReturnValueOnce(false);
    loadVerifyMock.mockReturnValueOnce(createDeferred<VerifyApi>().promise);

    const { container } = render(<App />);
    expect(container.querySelector('[data-slot="theme-toggle"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-verify"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-gguf"]')).toBeNull();
    expect(container.querySelector('[data-testid="nav-updates"]')).toBeNull();

    const notes = container.querySelectorAll('p.app__capability-note[role="note"]');
    expect(notes).toHaveLength(1);
    expect(notes[0].textContent).toContain('aplicação de ambiente de trabalho');
    expect(container.textContent).not.toContain('npm run tauri:dev');
    expect(container.textContent).not.toContain('Procurar actualizações');
    expect(container.querySelector('#model-path')).toBeNull();
  });

  it('mapeia erros distintos no UpdateResultCard com botão Tentar novamente e detalhes técnicos colapsados', async () => {
    loadVerifyMock.mockResolvedValueOnce({
      verifyAttestation: async () => ({
        ok: false,
        sha256: true,
        signature: true,
        inclusion: false,
        quorum: true,
        error: 'merkle inclusion proof invalid',
      }),
      dispose: vi.fn(),
    });
    checkForUpdateMock
      .mockResolvedValueOnce({
        kind: 'failed',
        message: 'no update asset matched target linux-x86_64',
      })
      .mockResolvedValueOnce({
        kind: 'failed',
        message: 'wss://relay.primal.net: recv message response timeout',
      });

    const { container } = render(<App />);
    await flushMicrotasks();

    click(container.querySelector('[data-testid="nav-updates"]')!);

    const updateButton = Array.from(container.querySelectorAll('main button')).find((button) =>
      button.textContent?.includes('Procurar actualizações'),
    ) as HTMLButtonElement;

    click(updateButton);
    await flushMicrotasks();

    const alertCard = container.querySelector('[role="alert"]');
    expect(alertCard).not.toBeNull();
    expect(alertCard?.textContent).toContain('sistema operativo');
    expect(alertCard?.textContent).not.toContain('relays');

    const detailsTrigger = alertCard?.querySelector<HTMLButtonElement>(
      '.app-tech-details__trigger',
    );
    const detailsPanel = alertCard?.querySelector<HTMLDivElement>('.app-tech-details__panel');
    expect(detailsTrigger?.getAttribute('aria-expanded')).toBe('false');
    expect(detailsPanel?.hidden).toBe(true);

    click(detailsTrigger as HTMLButtonElement);
    expect(detailsTrigger?.getAttribute('aria-expanded')).toBe('true');
    expect(detailsPanel?.hidden).toBe(false);
    expect(detailsPanel?.textContent).toContain('no update asset matched target linux-x86_64');

    const retryButton = Array.from(alertCard?.querySelectorAll('button') ?? []).find((button) =>
      button.textContent?.includes('Tentar novamente'),
    ) as HTMLButtonElement;
    expect(retryButton).toBeDefined();

    click(retryButton);
    await flushMicrotasks();

    expect(checkForUpdateMock).toHaveBeenCalledTimes(2);
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Não foi possível contactar o serviço de actualizações.',
    );
  });

  it('selecciona ficheiro .gguf no Tauri, copia digest e verifica atestação ligada', async () => {
    loadVerifyMock.mockResolvedValueOnce({
      verifyAttestation: async () => ({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      }),
      dispose: vi.fn(),
    });
    pickGgufModelFileMock.mockResolvedValueOnce({
      kind: 'selected',
      path: '/modelos/arkhe-v3.gguf',
    });
    const digest = 'f'.repeat(64);
    inspectGgufModelMock.mockResolvedValueOnce({
      kind: 'inspected',
      inspection: {
        path: '/modelos/arkhe-v3.gguf',
        bytes: 211456,
        digest_hex: digest,
        header: {
          ok: true,
          magic_ok: true,
          available_bytes: 211456,
          version: 3,
          tensor_count: 24,
          metadata_kv_count: 18,
          error: null,
        },
      },
    });
    verifyModelAttestationMock
      .mockResolvedValueOnce({
        kind: 'verified',
        report: {
          ok: true,
          header: {
            ok: true,
            magic_ok: true,
            available_bytes: 211456,
            version: 3,
            tensor_count: 24,
            metadata_kv_count: 18,
            error: null,
          },
          model_digest_hex: digest,
          declared_payload_digest_hex: digest,
          link: { ok: true, expected_hex: digest, computed_hex: digest, error: null },
          payload_is_model: true,
          attestation: {
            ok: true,
            sha256: true,
            signature: true,
            inclusion: true,
            quorum: true,
            error: null,
          },
          error: null,
        },
      })
      .mockResolvedValueOnce({
        kind: 'verified',
        report: {
          ok: false,
          header: {
            ok: true,
            magic_ok: true,
            available_bytes: 211456,
            version: 3,
            tensor_count: 24,
            metadata_kv_count: 18,
            error: null,
          },
          model_digest_hex: digest,
          declared_payload_digest_hex: '0'.repeat(64),
          link: {
            ok: false,
            expected_hex: '0'.repeat(64),
            computed_hex: digest,
            error: 'digest diverge',
          },
          payload_is_model: false,
          attestation: {
            ok: false,
            sha256: true,
            signature: false,
            inclusion: true,
            quorum: true,
            error: 'assinatura inválida',
          },
          error: 'link: o modelo não tem o digest que a atestação declara',
        },
      });

    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    const { container } = render(<App />);
    await flushMicrotasks();

    // Carregar exemplo na vista de verificação
    const sampleButton = Array.from(container.querySelectorAll('main button')).find((b) =>
      b.textContent?.includes('Carregar exemplo'),
    ) as HTMLButtonElement;
    click(sampleButton);
    await flushMicrotasks();

    // Alternar para Modelo GGUF e escolher ficheiro
    click(container.querySelector('[data-testid="nav-gguf"]')!);
    const pickButton = Array.from(container.querySelectorAll('main button')).find((b) =>
      b.textContent?.includes('Escolher ficheiro…'),
    ) as HTMLButtonElement;
    expect(pickButton.disabled).toBe(false);
    click(pickButton);
    await flushMicrotasks();

    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    expect(modelInput.value).toBe('/modelos/arkhe-v3.gguf');

    // Copiar digest escreve no clipboard e anuncia via aria-live="polite"
    const copyButton = Array.from(container.querySelectorAll('main button')).find((b) =>
      b.textContent?.includes('Copiar'),
    ) as HTMLButtonElement;
    expect(copyButton).toBeDefined();
    click(copyButton);
    await flushMicrotasks();

    expect(writeText).toHaveBeenCalledWith(digest);
    expect(copyButton.textContent).toContain('Copiado');
    expect(container.textContent).toContain('Digest SHA-256 do modelo copiado');

    const linkedButton = Array.from(container.querySelectorAll('main button')).find((b) =>
      b.textContent?.includes('Verificar atestação deste modelo'),
    ) as HTMLButtonElement;
    expect(linkedButton.disabled).toBe(false);

    click(linkedButton);
    await flushMicrotasks();
    expect(container.textContent).toContain('Ligação modelo-atestação: Verificada');
    expect(container.textContent).toContain('Pipeline (4/4 estágios)');

    click(linkedButton);
    await flushMicrotasks();
    expect(container.textContent).toContain('Ligação modelo-atestação: Rejeitada');
    expect(container.textContent).toContain(
      'link: o modelo não tem o digest que a atestação declara',
    );
  });

  it('termina o worker via dispose() e ignora respostas tardias quando desmontado durante uma verificação', async () => {
    const verifyDeferred = createDeferred<AttestationReport>();
    const dispose = vi.fn();
    loadVerifyMock.mockResolvedValueOnce({
      verifyAttestation: () => verifyDeferred.promise,
      dispose,
    });

    const { container } = render(<App />);
    await flushMicrotasks();

    const attestationForm = container.querySelector('main form') as HTMLFormElement;
    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    setInputValue(attestationInput, '{"ok":true}');
    submitForm(attestationForm);

    expect(attestationForm.getAttribute('aria-busy')).toBe('true');

    cleanupAll();
    expect(dispose).toHaveBeenCalledTimes(1);

    await act(async () => {
      verifyDeferred.resolve({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      });
      await verifyDeferred.promise;
    });
  });
});
