import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { InspectionResult } from '../src/app/gguf-adapter';
import type { UpdateCheck } from '../src/app/updater-adapter';
import type { AttestationReport, VerifyApi } from '../src/app/verify-adapter';
import { cleanupAll, click, render } from './render';

const loadVerifyMock = vi.fn<() => Promise<VerifyApi>>();
const nativeInspectionAvailableMock = vi.fn<() => boolean>();
const inspectGgufModelMock = vi.fn<(path: string) => Promise<InspectionResult>>();
const updaterRuntimeAvailableMock = vi.fn<() => boolean>();
const checkForUpdateMock = vi.fn<() => Promise<UpdateCheck>>();

vi.mock('../src/app/verify-adapter', () => ({
  loadVerify: () => loadVerifyMock(),
}));

vi.mock('../src/app/gguf-adapter', () => ({
  nativeInspectionAvailable: () => nativeInspectionAvailableMock(),
  inspectGgufModel: (path: string) => inspectGgufModelMock(path),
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

describe('App accessibility — live regions, aria-busy, and focusable failure details', () => {
  beforeEach(() => {
    loadVerifyMock.mockReset();
    nativeInspectionAvailableMock.mockReset();
    inspectGgufModelMock.mockReset();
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
    expect(badgeRow!.textContent).toContain('verificador WASM: a carregar');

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
    expect(badgeRow!.textContent).toContain('verificador WASM: pronto');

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
    expect(secondBadgeRow.textContent).toContain('verificador WASM: indisponível');

    const alertCard = second.container.querySelector('[role="alert"]');
    expect(alertCard).not.toBeNull();
    expect(alertCard!.textContent).toContain('Falha ao carregar o verificador WASM');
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
    const attestationForm = container.querySelectorAll('form')[0] as HTMLFormElement;
    const badgeRow = container.querySelector('.app__badge-row')!;
    const wasmHint = container.querySelectorAll(
      'span.app__hint[role="status"][aria-live="polite"]',
    )[0]!;

    expect(loadVerifyMock).toHaveBeenCalledTimes(1);
    expect(attestationForm.getAttribute('aria-busy')).toBe('true');

    await act(async () => {
      firstAttempt.reject(new Error('Failed to fetch arkhe_verify_wasm_bg.wasm (HTTP 404)'));
      await firstAttempt.promise.catch(() => {});
    });

    expect(attestationForm.getAttribute('aria-busy')).toBe('false');
    expect(badgeRow.textContent).toContain('verificador WASM: indisponível');

    const alertCard = container.querySelector('[role="alert"]');
    expect(alertCard).not.toBeNull();
    expect(alertCard!.textContent).toContain('Falha ao carregar o verificador WASM');

    const detail = alertCard!.querySelector<HTMLPreElement>('pre.app-failure__detail')!;
    expect(detail.textContent).toBe('Failed to fetch arkhe_verify_wasm_bg.wasm (HTTP 404)');
    expect(detail.getAttribute('tabindex')).toBe('0');
    expect(detail.getAttribute('role')).toBe('region');
    expect(detail.getAttribute('aria-label')).toBe('Detalhes do erro');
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
    expect(badgeRow.textContent).toContain('verificador WASM: a carregar');
    expect(wasmHint.textContent).toBe('a carregar o verificador…');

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
    expect(badgeRow.textContent).toContain('verificador WASM: pronto');
    expect(wasmHint.textContent).toBe('');
    expect(container.querySelector('[role="alert"]')).toBeNull();

    const attestationInput = container.querySelector('#attestation') as HTMLInputElement;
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
    expect(detail!.textContent).toBe('Erro desconhecido ao carregar o verificador WASM.');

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

  it('mantém os três hints de carregamento montados como regiões live e actualiza aria-busy', async () => {
    const wasmDeferred = createDeferred<VerifyApi>();
    const inspectDeferred = createDeferred<InspectionResult>();
    const updateDeferred = createDeferred<UpdateCheck>();

    loadVerifyMock.mockReturnValueOnce(wasmDeferred.promise);
    inspectGgufModelMock.mockReturnValueOnce(inspectDeferred.promise);
    checkForUpdateMock.mockReturnValueOnce(updateDeferred.promise);

    const { container } = render(<App />);

    const forms = container.querySelectorAll('form');
    expect(forms).toHaveLength(2);
    const attestationForm = forms[0] as HTMLFormElement;
    const ggufForm = forms[1] as HTMLFormElement;
    const updateButton = Array.from(container.querySelectorAll('button')).find((button) =>
      button.textContent?.includes('Procurar actualizações'),
    ) as HTMLButtonElement;
    expect(updateButton).toBeDefined();

    const liveHints = Array.from(
      container.querySelectorAll('span.app__hint[role="status"][aria-live="polite"]'),
    );
    expect(liveHints).toHaveLength(3);
    const [wasmHint, ggufHint, updateHint] = liveHints;

    // Estado inicial: WASM a carregar, GGUF e updater ociosos
    expect(attestationForm.getAttribute('aria-busy')).toBe('true');
    expect(wasmHint.textContent).toBe('a carregar o verificador…');
    expect(ggufForm.getAttribute('aria-busy')).toBe('false');
    expect(ggufHint.textContent).toBe('');
    expect(updateButton.getAttribute('aria-busy')).toBe('false');
    expect(updateHint.textContent).toBe('');

    // WASM fica pronto -> hint esvazia mas continua montado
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

    // Verificação de atestação em curso -> aria-busy=true, botão desactivado e texto no live region
    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    const verifyButton = attestationForm.querySelector(
      'button[type="submit"]',
    ) as HTMLButtonElement;
    setInputValue(attestationInput, '{"ok":true}');
    submitForm(attestationForm);

    expect(attestationForm.getAttribute('aria-busy')).toBe('true');
    expect(verifyButton.disabled).toBe(true);
    expect(wasmHint.textContent).toBe('a verificar a atestação…');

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
    expect(wasmHint.isConnected).toBe(true);
    expect(wasmHint.textContent).toBe('');

    // Inspecção GGUF em curso -> aria-busy=true e texto no live region persistente
    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    setInputValue(modelInput, '/modelos/teste.gguf');
    submitForm(ggufForm);

    expect(ggufForm.getAttribute('aria-busy')).toBe('true');
    expect(ggufHint.textContent).toBe('a ler o arquivo…');

    await act(async () => {
      inspectDeferred.resolve({ kind: 'unavailable' });
      await inspectDeferred.promise;
    });

    expect(ggufForm.getAttribute('aria-busy')).toBe('false');
    expect(ggufHint.isConnected).toBe(true);
    expect(ggufHint.textContent).toBe('');

    // Consulta de actualizações em curso -> aria-busy=true e texto no live region persistente
    click(updateButton);

    expect(updateButton.getAttribute('aria-busy')).toBe('true');
    expect(updateHint.textContent).toBe('a ler o manifesto publicado…');

    await act(async () => {
      updateDeferred.resolve({ kind: 'no-release' });
      await updateDeferred.promise;
    });

    expect(updateButton.getAttribute('aria-busy')).toBe('false');
    expect(updateHint.isConnected).toBe(true);
    expect(updateHint.textContent).toBe('');
  });

  it('torna os três blocos .app-failure__detail focáveis por teclado com role="region" e aria-label', async () => {
    const verifyAttestation = vi.fn(async () => {
      throw new Error('erro-attestation: ' + 'x'.repeat(160));
    });
    loadVerifyMock.mockResolvedValueOnce({ verifyAttestation, dispose: vi.fn() });
    inspectGgufModelMock.mockResolvedValueOnce({
      kind: 'failed',
      message: 'erro-gguf: ' + 'y'.repeat(160),
    });
    checkForUpdateMock.mockResolvedValueOnce({
      kind: 'failed',
      message: 'erro-updater: ' + 'z'.repeat(160),
    });

    const { container } = render(<App />);

    // Espera o loadVerify resolver
    await act(async () => {
      await Promise.resolve();
    });

    const forms = container.querySelectorAll('form');
    const attestationForm = forms[0] as HTMLFormElement;
    const ggufForm = forms[1] as HTMLFormElement;
    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    const updateButton = Array.from(container.querySelectorAll('button')).find((button) =>
      button.textContent?.includes('Procurar actualizações'),
    ) as HTMLButtonElement;

    // 1. Falha de atestação
    setInputValue(attestationInput, '{"broken":true}');
    await act(async () => {
      attestationForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });

    // 2. Falha de inspecção GGUF
    setInputValue(modelInput, '/modelos/inexistente.gguf');
    await act(async () => {
      ggufForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });

    // 3. Falha de consulta de actualizações
    await act(async () => {
      updateButton.click();
      await Promise.resolve();
    });

    const details = Array.from(
      container.querySelectorAll<HTMLPreElement>('pre.app-failure__detail'),
    );
    expect(details).toHaveLength(3);

    expect(details[0].textContent).toContain('erro-attestation:');
    expect(details[1].textContent).toContain('erro-gguf:');
    expect(details[2].textContent).toContain('erro-updater:');

    for (const detail of details) {
      expect(detail.getAttribute('tabindex')).toBe('0');
      expect(detail.getAttribute('role')).toBe('region');
      expect(detail.getAttribute('aria-label')).toContain('Detalhes do erro');
      detail.focus();
      expect(document.activeElement).toBe(detail);
    }
  });

  it('mantém os cartões de resultado com role="status" e cobre estados de relatório, inspecção e actualização', async () => {
    const verifyAttestation = vi
      .fn()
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
      });

    loadVerifyMock.mockResolvedValueOnce({ verifyAttestation, dispose: vi.fn() });
    inspectGgufModelMock
      .mockResolvedValueOnce({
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
      })
      .mockResolvedValueOnce({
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

    checkForUpdateMock
      .mockResolvedValueOnce({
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
      })
      .mockResolvedValueOnce({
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
      })
      .mockResolvedValueOnce({ kind: 'unavailable' });

    const { container } = render(<App />);
    await act(async () => {
      await Promise.resolve();
    });

    const [attestationForm, ggufForm] = Array.from(container.querySelectorAll('form'));
    const attestationInput = container.querySelector('#attestation') as HTMLInputElement;
    const trustRootInput = container.querySelector('#trust-root') as HTMLInputElement;
    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    const updateButton = Array.from(container.querySelectorAll('button')).find((button) =>
      button.textContent?.includes('Procurar actualizações'),
    ) as HTMLButtonElement;

    setInputValue(attestationInput, '{"ok":true}');
    setInputValue(trustRootInput, '["abcd"]');

    // ReportCard: verified, partial, error
    await act(async () => {
      attestationForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Verificada');

    await act(async () => {
      attestationForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Parcial');
    expect(container.textContent).toContain('assinatura inválida');

    await act(async () => {
      attestationForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Rejeitada');

    // InspectionReportCard: valid & invalid header
    setInputValue(modelInput, '/modelos/valido.gguf');
    await act(async () => {
      ggufForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(container.textContent).toContain('cabeçalho GGUF válido');

    setInputValue(modelInput, '/modelos/truncado.gguf');
    await act(async () => {
      ggufForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(container.textContent).toContain('cabeçalho recusado');
    expect(container.textContent).toContain('ausente');

    // UpdateResultCard: available, current, unavailable
    await act(async () => {
      updateButton.click();
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Actualização disponível');
    expect(container.textContent).toContain('correcções de acessibilidade');

    await act(async () => {
      updateButton.click();
      await Promise.resolve();
    });
    expect(container.textContent).toContain('já actualizado');
    expect(container.textContent).toContain('não declarado');

    await act(async () => {
      updateButton.click();
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Consulta indisponível');
  });

  it('mostra notas role="note" fora do Tauri mantendo as regiões live dos hints', () => {
    nativeInspectionAvailableMock.mockReturnValueOnce(false);
    updaterRuntimeAvailableMock.mockReturnValueOnce(false);
    loadVerifyMock.mockReturnValueOnce(createDeferred<VerifyApi>().promise);

    const { container } = render(<App />);
    expect(container.querySelectorAll('p.app__hint[role="note"]')).toHaveLength(2);
    expect(
      container.querySelectorAll('span.app__hint[role="status"][aria-live="polite"]'),
    ).toHaveLength(3);
  });

  it('termina o worker via dispose() e ignora respostas tardias quando desmontado durante uma verificação', async () => {
    const verifyDeferred = createDeferred<AttestationReport>();
    const dispose = vi.fn();
    loadVerifyMock.mockResolvedValueOnce({
      verifyAttestation: () => verifyDeferred.promise,
      dispose,
    });

    const { container } = render(<App />);
    await act(async () => {
      await Promise.resolve();
    });

    const attestationForm = container.querySelectorAll('form')[0] as HTMLFormElement;
    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    setInputValue(attestationInput, '{"ok":true}');
    submitForm(attestationForm);

    expect(attestationForm.getAttribute('aria-busy')).toBe('true');

    cleanupAll();
    expect(dispose).toHaveBeenCalledTimes(1);

    // Resolver tarde não deve causar erro nem tentar actualizar estado desmontado.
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
