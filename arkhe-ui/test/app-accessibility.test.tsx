import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type {
  FilePickResult,
  InspectGgufOptions,
  InspectionResult,
  ModelAttestationResult,
} from '../src/app/gguf-adapter';
import type { CheckForUpdateOptions, UpdateCheck } from '../src/app/updater-adapter';
import type { AttestationReport, VerifyApi } from '../src/app/verify-adapter';
import { cleanupAll, click, render } from './render';

const loadVerifyMock = vi.fn<() => Promise<VerifyApi>>();
const nativeInspectionAvailableMock = vi.fn<() => boolean>();
const inspectGgufModelMock =
  vi.fn<(path: string, options?: InspectGgufOptions) => Promise<InspectionResult>>();
const pickGgufModelFileMock = vi.fn<() => Promise<FilePickResult>>();
const verifyModelAttestationMock =
  vi.fn<(path: string, att: string, tr: string) => Promise<ModelAttestationResult>>();
const updaterRuntimeAvailableMock = vi.fn<() => boolean>();
const checkForUpdateMock = vi.fn<(options?: CheckForUpdateOptions) => Promise<UpdateCheck>>();

vi.mock('../src/app/verify-adapter', () => ({
  loadVerify: () => loadVerifyMock(),
}));

vi.mock('../src/app/gguf-adapter', () => ({
  nativeInspectionAvailable: () => nativeInspectionAvailableMock(),
  inspectGgufModel: (path: string, options?: InspectGgufOptions) =>
    inspectGgufModelMock(path, options),
  pickGgufModelFile: () => pickGgufModelFileMock(),
  verifyModelAttestation: (path: string, att: string, tr: string) =>
    verifyModelAttestationMock(path, att, tr),
}));

vi.mock('../src/app/updater-adapter', () => ({
  updaterRuntimeAvailable: () => updaterRuntimeAvailableMock(),
  checkForUpdate: (options?: CheckForUpdateOptions) => checkForUpdateMock(options),
}));

import { App, GGUF_INSPECT_TIMEOUT_MS, UPDATE_CHECK_TIMEOUT_MS } from '../src/app/App';
import { ErrorBoundary } from '../src/app/ErrorBoundary';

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
    pickGgufModelFileMock.mockReset();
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
    const trustRootInput = container.querySelector('#trust-root') as HTMLTextAreaElement;
    const verifyButton = attestationForm.querySelector(
      'button[type="submit"]',
    ) as HTMLButtonElement;
    setInputValue(attestationInput, '{"ok":true}');
    expect(verifyButton.disabled).toBe(true);
    setInputValue(trustRootInput, '["abcd"]');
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
    expect(wasmHint.textContent).toBe('A carregar o verificador local…');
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
    const trustRootInput = container.querySelector('#trust-root') as HTMLTextAreaElement;
    const verifyButton = attestationForm.querySelector(
      'button[type="submit"]',
    ) as HTMLButtonElement;
    setInputValue(attestationInput, '{"ok":true}');
    setInputValue(trustRootInput, '["abcd"]');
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
    expect(ggufHint.textContent).toBe('A ler o ficheiro…');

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
    expect(updateHint.textContent).toBe('A verificar actualizações…');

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
    const trustRootInput = container.querySelector('#trust-root') as HTMLTextAreaElement;
    setInputValue(attestationInput, '{"broken":true}');
    setInputValue(trustRootInput, '["abcd"]');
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

    const triggers = Array.from(
      container.querySelectorAll<HTMLButtonElement>('.app-tech-details__trigger'),
    );
    expect(triggers).toHaveLength(3);
    for (const trigger of triggers) {
      expect(trigger.getAttribute('aria-expanded')).toBe('false');
      click(trigger);
      expect(trigger.getAttribute('aria-expanded')).toBe('true');
    }

    const details = Array.from(
      container.querySelectorAll<HTMLPreElement>('pre.app-failure__detail'),
    );
    expect(details).toHaveLength(3);

    expect(details[0].textContent).toContain('erro-attestation:');
    expect(details[1].textContent).toContain('erro-gguf:');
    expect(details[2].textContent).toContain('erro-updater:');

    const expectedLabels = [
      'Detalhes do erro: verificação',
      'Detalhes do erro: inspecção',
      'Detalhes do erro: actualizações',
    ];
    for (const [index, detail] of details.entries()) {
      expect(detail.getAttribute('tabindex')).toBe('0');
      expect(detail.getAttribute('role')).toBe('region');
      expect(detail.getAttribute('aria-label')).toContain('Detalhes técnicos');
      detail.focus();
      expect(document.activeElement).toBe(detail);
    }
    expect(new Set(details.map((d) => d.getAttribute('aria-label'))).size).toBe(details.length);
  });

  it('pré-monta as três regiões live de resultado, anuncia resumos concisos e não coloca role="status" nos cartões externos', async () => {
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
      .mockReturnValueOnce({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      })
      .mockReturnValueOnce({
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
      .mockImplementationOnce(() => {
        throw new Error('erro de parse');
      });

    loadVerifyMock.mockResolvedValueOnce({ verifyAttestation });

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

    // Todas as três regiões live de resultado existem desde o render inicial dentro de <main>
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

    // ReportCard: verified -> repetição idêntica -> partial -> error -> failure (alert)
    await act(async () => {
      attestationForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Verificada');
    expect(reportLive.textContent).toBe(
      'Resultado: Verificada. Os quatro estágios do pipeline concordam.',
    );
    const firstReportSpan = reportLive.firstElementChild;
    expect(firstReportSpan).not.toBeNull();

    // Re-submissão com resultado idêntico muta o nó interno mantendo o container live
    await act(async () => {
      attestationForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(main.querySelectorAll('div.app__sr-only[role="status"]')[0]).toBe(reportLive);
    expect(reportLive.firstElementChild).not.toBe(firstReportSpan);
    expect(reportLive.textContent).toBe(
      'Resultado: Verificada. Os quatro estágios do pipeline concordam.',
    );

    await act(async () => {
      attestationForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Parcial');
    expect(container.textContent).toContain('assinatura inválida');
    expect(reportLive.textContent).toBe('Resultado: Parcial. 1 de 4 estágios falharam.');

    await act(async () => {
      attestationForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Rejeitada');
    expect(reportLive.textContent).toBe('Resultado: Rejeitada. 4 de 4 estágios falharam.');

    // Cartão de resultado externo não tem role="status" nem aria-live
    const reportHeading = Array.from(container.querySelectorAll('h2')).find(
      (heading) => heading.textContent === 'Resultado',
    )!;
    const reportCard = reportHeading.closest('[role="status"], [aria-live]');
    expect(reportCard).toBeNull();

    // Erro de verificação usa role="alert" e limpa a região status para evitar anúncio duplicado
    await act(async () => {
      attestationForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(reportLive.textContent).toBe('');
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Não foi possível verificar a atestação',
    );

    // InspectionReportCard: valid -> limpeza durante nova leitura -> invalid -> unavailable -> failed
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
    expect(container.textContent).toContain('cabeçalho GGUF válido');
    expect(inspectionLive.textContent).toBe('Inspecção do modelo: cabeçalho GGUF válido.');

    const inspectionHeading = Array.from(container.querySelectorAll('h2')).find(
      (heading) => heading.textContent === 'Inspecção do modelo',
    )!;
    expect(inspectionHeading.closest('[role="status"], [aria-live]')).toBeNull();

    // Iniciar nova inspecção limpa o anúncio anterior enquanto decorre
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
    expect(container.textContent).toContain('cabeçalho recusado');
    expect(container.textContent).toContain('ausente');
    expect(inspectionLive.textContent).toBe('Inspecção do modelo: cabeçalho recusado.');

    await act(async () => {
      ggufForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(inspectionLive.textContent).toBe('Inspecção indisponível: sem runtime Tauri.');
    const unavailableInspectionHeading = Array.from(container.querySelectorAll('h2')).find(
      (heading) => heading.textContent === 'Inspecção indisponível',
    )!;
    expect(unavailableInspectionHeading.closest('[role="status"], [aria-live]')).toBeNull();

    await act(async () => {
      ggufForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(inspectionLive.textContent).toBe('');

    // UpdateResultCard: available -> limpeza durante nova consulta -> current -> unavailable -> no-release -> failed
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
    expect(container.textContent).toContain('Actualização disponível');
    expect(container.textContent).toContain('correcções de acessibilidade');
    expect(updateLive.textContent).toBe(
      'Actualização disponível: versão 0.2.0. Corre a 0.1.0; está publicado 0.2.0, que é mais recente.',
    );

    const updateHeading = Array.from(container.querySelectorAll('h2')).find(
      (heading) => heading.textContent === 'Actualização disponível',
    )!;
    expect(updateHeading.closest('[role="status"], [aria-live]')).toBeNull();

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
    expect(container.textContent).toContain('já actualizado');
    expect(container.textContent).toContain('não declarado');
    expect(updateLive.textContent).toBe(
      'Sem novidade: já actualizado. Corre a 0.2.0; a versão publicada (0.2.0) não é mais recente.',
    );

    await act(async () => {
      updateButton.click();
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Consulta indisponível');
    expect(updateLive.textContent).toBe('Consulta indisponível: fora do Tauri.');

    await act(async () => {
      updateButton.click();
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Nada publicado');
    expect(updateLive.textContent).toBe('Nada publicado: sem release.');

    await act(async () => {
      updateButton.click();
      await Promise.resolve();
    });
    expect(updateLive.textContent).toBe('');

    // Os três nós de região live permaneceram exactamente os mesmos no DOM
    const finalLiveRegions = Array.from(
      main.querySelectorAll<HTMLDivElement>(
        'div.app__sr-only[role="status"][aria-live="polite"][aria-atomic="true"]',
      ),
    );
    expect(finalLiveRegions).toEqual([reportLive, inspectionLive, updateLive]);
  });

  it('mostra notas role="note" e desactiva ambos os botões nativos fora do Tauri, mantendo as regiões live dos hints', () => {
    nativeInspectionAvailableMock.mockReturnValueOnce(false);
    updaterRuntimeAvailableMock.mockReturnValueOnce(false);
    loadVerifyMock.mockReturnValueOnce(createDeferred<VerifyApi>().promise);

    const { container } = render(<App />);
    expect(container.querySelector('[data-slot="theme-toggle"]')).not.toBeNull();
    expect(container.querySelectorAll('p.app__hint[role="note"]')).toHaveLength(2);
    expect(
      container.querySelectorAll('span.app__hint[role="status"][aria-live="polite"]'),
    ).toHaveLength(3);

    const inspectButton = Array.from(container.querySelectorAll('button')).find((button) =>
      button.textContent?.includes('Inspecionar'),
    ) as HTMLButtonElement;
    const updateButton = Array.from(container.querySelectorAll('button')).find((button) =>
      button.textContent?.includes('Procurar actualizações'),
    ) as HTMLButtonElement;
    expect(inspectButton.disabled).toBe(true);
    expect(updateButton.disabled).toBe(true);
  });

  it('mapeia erros distintos no UpdateResultCard com botão Tentar novamente e detalhes técnicos colapsados', async () => {
    loadVerifyMock.mockResolvedValueOnce({
      verifyAttestation: () => ({
        ok: false,
        sha256: true,
        signature: true,
        inclusion: false,
        quorum: true,
        error: 'merkle inclusion proof invalid',
      }),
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
    await act(async () => {
      await Promise.resolve();
    });

    const updateButton = Array.from(container.querySelectorAll('button')).find((button) =>
      button.textContent?.includes('Procurar actualizações'),
    ) as HTMLButtonElement;

    // 1. AssetNotFound -> mensagem de plataforma sem alegar falha de rede/relays
    await act(async () => {
      updateButton.click();
      await Promise.resolve();
    });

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

    // 2. Tentar novamente -> chama checkForUpdate novamente e classifica timeout de rede
    const retryButton = Array.from(alertCard?.querySelectorAll('button') ?? []).find((button) =>
      button.textContent?.includes('Tentar novamente'),
    ) as HTMLButtonElement;
    expect(retryButton).toBeDefined();

    await act(async () => {
      retryButton.click();
      await Promise.resolve();
    });

    expect(checkForUpdateMock).toHaveBeenCalledTimes(2);
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Não foi possível contactar o serviço de actualizações.',
    );
  });

  it('suporta Textarea multilinha, Carregar exemplo, upload .json e drag-and-drop', async () => {
    loadVerifyMock.mockResolvedValueOnce({
      verifyAttestation: () => ({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      }),
    });

    const { container } = render(<App />);
    await act(async () => {
      await Promise.resolve();
    });

    const attestationField = container.querySelector('#attestation') as HTMLTextAreaElement;
    const trustRootField = container.querySelector('#trust-root') as HTMLTextAreaElement;
    expect(attestationField.tagName).toBe('TEXTAREA');
    expect(trustRootField.tagName).toBe('TEXTAREA');

    // Carregar exemplo preenche ambos os campos com JSON multilinha
    const sampleButton = Array.from(container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Carregar exemplo'),
    ) as HTMLButtonElement;
    expect(sampleButton).toBeDefined();
    click(sampleButton);

    expect(attestationField.value).toContain('\n');
    expect(attestationField.value).toContain('payload_b64');
    expect(trustRootField.value).toContain('\n');

    // Upload .json via input file para o trust root
    const fileInputs = Array.from(
      container.querySelectorAll<HTMLInputElement>('input[type="file"]'),
    );
    expect(fileInputs).toHaveLength(2);
    const jsonFile = new File(['["aaaa"]'], 'trust-root.json', { type: 'application/json' });
    Object.defineProperty(fileInputs[1], 'files', { value: [jsonFile], configurable: true });
    await act(async () => {
      fileInputs[1].dispatchEvent(new Event('change', { bubbles: true }));
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(trustRootField.value).toBe('["aaaa"]');

    // Drag-and-drop de um .json sobre o campo da atestação
    const dropzone = attestationField.closest('.app-form__dropzone') as HTMLDivElement;
    const droppedFile = new File(['{"dropped":true}'], 'att.json', { type: 'application/json' });
    await act(async () => {
      const dropEvent = new Event('drop', { bubbles: true, cancelable: true }) as DragEvent;
      Object.defineProperty(dropEvent, 'dataTransfer', {
        value: { files: [droppedFile] },
      });
      dropzone.dispatchEvent(dropEvent);
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(attestationField.value).toBe('{"dropped":true}');
  });

  it('selecciona ficheiro .gguf no Tauri, desactiva fora do Tauri, copia digest e verifica atestação ligada', async () => {
    loadVerifyMock.mockResolvedValueOnce({
      verifyAttestation: () => ({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      }),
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
    await act(async () => {
      await Promise.resolve();
    });

    // Seleccionar ficheiro popula #model-path
    const pickButton = Array.from(container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Selecionar ficheiro'),
    ) as HTMLButtonElement;
    expect(pickButton.disabled).toBe(false);
    await act(async () => {
      pickButton.click();
      await Promise.resolve();
    });
    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    expect(modelInput.value).toBe('/modelos/arkhe-v3.gguf');

    // Inspecionar o modelo
    const ggufForm = container.querySelectorAll('form')[1] as HTMLFormElement;
    await act(async () => {
      ggufForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });

    // Copiar digest escreve no clipboard e anuncia via aria-live="polite"
    const copyButton = Array.from(container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Copiar'),
    ) as HTMLButtonElement;
    expect(copyButton).toBeDefined();
    await act(async () => {
      copyButton.click();
      await Promise.resolve();
    });
    expect(writeText).toHaveBeenCalledWith(digest);
    expect(copyButton.textContent).toContain('Copiado');
    const srStatus = container.querySelector('.app__sr-only[role="status"][aria-live="polite"]');
    expect(srStatus?.textContent).toContain('Digest SHA-256 copiado');

    // Carregar exemplo e verificar ligação do modelo (verificada -> rejeitada)
    const sampleButton = Array.from(container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Carregar exemplo'),
    ) as HTMLButtonElement;
    click(sampleButton);

    const linkedButton = Array.from(container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Verificar atestação deste modelo'),
    ) as HTMLButtonElement;
    expect(linkedButton.disabled).toBe(false);

    await act(async () => {
      linkedButton.click();
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Ligação modelo-atestação: Verificada');
    expect(container.textContent).toContain('Pipeline (4/4 estágios)');

    await act(async () => {
      linkedButton.click();
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Ligação modelo-atestação: Rejeitada');
    expect(container.textContent).toContain(
      'link: o modelo não tem o digest que a atestação declara',
    );

    // Fora do Tauri, o botão Selecionar ficheiro fica desactivado
    nativeInspectionAvailableMock.mockReturnValueOnce(false);
    updaterRuntimeAvailableMock.mockReturnValueOnce(false);
    loadVerifyMock.mockReturnValueOnce(createDeferred<VerifyApi>().promise);
    const browserRender = render(<App />);
    const browserPickButton = Array.from(browserRender.container.querySelectorAll('button')).find(
      (b) => b.textContent?.includes('Selecionar ficheiro'),
    ) as HTMLButtonElement;
    expect(browserPickButton.disabled).toBe(true);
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
    const trustRootInput = container.querySelector('#trust-root') as HTMLTextAreaElement;
    setInputValue(attestationInput, '{"ok":true}');
    setInputValue(trustRootInput, '["abcd"]');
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

  it('mantém Verificar desactivado com trust root vazio e mostra validação inline com aria-invalid ao perder foco', async () => {
    loadVerifyMock.mockResolvedValueOnce({
      verifyAttestation: vi.fn(),
      dispose: vi.fn(),
    });

    const { container } = render(<App />);
    await act(async () => {
      await Promise.resolve();
    });

    const disclosureBtn = Array.from(container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Editar JSON manualmente'),
    )!;
    click(disclosureBtn);

    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    const trustRootInput = container.querySelector('#trust-root') as HTMLTextAreaElement;
    const verifyButton = container.querySelector('button[type="submit"]') as HTMLButtonElement;

    setInputValue(attestationInput, '{"ok":true}');
    expect(verifyButton.disabled).toBe(true);
    expect(trustRootInput.getAttribute('aria-invalid')).toBeNull();

    // Perder foco com #trust-root vazio -> aria-invalid="true" e mensagem ligada por aria-describedby
    act(() => {
      trustRootInput.focus();
      trustRootInput.blur();
    });
    expect(trustRootInput.getAttribute('aria-invalid')).toBe('true');
    expect(trustRootInput.getAttribute('aria-describedby')).toBe('trust-root-error');
    const trustRootError = container.querySelector('#trust-root-error');
    expect(trustRootError?.textContent).toContain('trust root em JSON');

    // JSON malformado no trust root continua inválido com mensagem apropriada
    setInputValue(trustRootInput, '{malformado');
    expect(trustRootInput.getAttribute('aria-invalid')).toBe('true');
    expect(container.querySelector('#trust-root-error')?.textContent).toContain('JSON inválido');

    // JSON válido limpa a validação e activa Verificar
    setInputValue(trustRootInput, '["abcd"]');
    expect(trustRootInput.getAttribute('aria-invalid')).toBeNull();
    expect(container.querySelector('#trust-root-error')).toBeNull();
    expect(verifyButton.disabled).toBe(false);

    // Perder foco com #attestation malformado também marca aria-invalid
    setInputValue(attestationInput, '{invalido');
    act(() => {
      attestationInput.focus();
      attestationInput.blur();
    });
    expect(attestationInput.getAttribute('aria-invalid')).toBe('true');
    expect(attestationInput.getAttribute('aria-describedby')).toBe('attestation-error');
    expect(container.querySelector('#attestation-error')?.textContent).toContain('JSON inválido');
  });

  it('fornece botões Tentar novamente e Limpar nos três cartões de falha (verificação, GGUF e actualizações)', async () => {
    const verifyAttestation = vi
      .fn()
      .mockRejectedValueOnce(new Error('erro de parse'))
      .mockResolvedValueOnce({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      });
    loadVerifyMock.mockResolvedValueOnce({ verifyAttestation, dispose: vi.fn() });

    inspectGgufModelMock
      .mockResolvedValueOnce({ kind: 'failed', message: 'ENOENT' })
      .mockResolvedValueOnce({ kind: 'failed', message: 'ENOENT 2' });

    checkForUpdateMock
      .mockResolvedValueOnce({ kind: 'failed', message: 'relay offline' })
      .mockResolvedValueOnce({ kind: 'no-release' });

    const { container } = render(<App />);
    await act(async () => {
      await Promise.resolve();
    });

    const [attestationForm, ggufForm] = Array.from(container.querySelectorAll('form'));
    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    const trustRootInput = container.querySelector('#trust-root') as HTMLTextAreaElement;
    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    const updateButton = Array.from(container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Procurar actualizações'),
    ) as HTMLButtonElement;

    // 1. Falha de verificação -> Tentar novamente recupera; se falhar de novo, Limpar fecha o cartão
    setInputValue(attestationInput, '{"ok":true}');
    setInputValue(trustRootInput, '["abcd"]');
    await act(async () => {
      attestationForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    const verifyAlert = container.querySelector('[role="alert"]')!;
    expect(verifyAlert.textContent).toContain('Não foi possível verificar a atestação');
    const verifyRetry = Array.from(verifyAlert.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Tentar novamente'),
    ) as HTMLButtonElement;
    const verifyClear = Array.from(verifyAlert.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Limpar'),
    ) as HTMLButtonElement;
    expect(verifyRetry).toBeDefined();
    expect(verifyClear).toBeDefined();

    await act(async () => {
      verifyRetry.click();
      await Promise.resolve();
    });
    expect(verifyAttestation).toHaveBeenCalledTimes(2);
    expect(container.querySelector('[role="alert"]')).toBeNull();
    expect(container.textContent).toContain('Verificada');

    // 2. Falha de inspecção GGUF -> Tentar novamente re-executa e Limpar fecha o cartão
    setInputValue(modelInput, '/modelos/em-falta.gguf');
    await act(async () => {
      ggufForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    const ggufAlert = container.querySelector('[role="alert"]')!;
    expect(ggufAlert.textContent).toContain('Não foi possível inspeccionar o modelo');
    const ggufRetry = Array.from(ggufAlert.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Tentar novamente'),
    ) as HTMLButtonElement;
    await act(async () => {
      ggufRetry.click();
      await Promise.resolve();
    });
    expect(inspectGgufModelMock).toHaveBeenCalledTimes(2);

    const ggufClear = Array.from(container.querySelectorAll('[role="alert"] button')).find((b) =>
      b.textContent?.includes('Limpar'),
    ) as HTMLButtonElement;
    click(ggufClear);
    expect(container.querySelector('[role="alert"]')).toBeNull();

    // 3. Falha de actualizações -> Limpar fecha e Tentar novamente volta a consultar
    await act(async () => {
      updateButton.click();
      await Promise.resolve();
    });
    const updateAlert = container.querySelector('[role="alert"]')!;
    expect(updateAlert.textContent).toContain('Não foi possível verificar actualizações');
    const updateRetry = Array.from(updateAlert.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Tentar novamente'),
    ) as HTMLButtonElement;
    const updateClear = Array.from(updateAlert.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Limpar'),
    ) as HTMLButtonElement;
    expect(updateClear).toBeDefined();

    await act(async () => {
      updateRetry.click();
      await Promise.resolve();
    });
    expect(checkForUpdateMock).toHaveBeenCalledTimes(2);
    expect(container.querySelector('[role="alert"]')).toBeNull();
  });

  it('permite cancelar inspectGgufModel e checkForUpdate em curso, reabilitando o botão e ignorando respostas tardias', async () => {
    loadVerifyMock.mockResolvedValueOnce({ verifyAttestation: vi.fn(), dispose: vi.fn() });
    const inspectDeferred = createDeferred<InspectionResult>();
    const updateDeferred = createDeferred<UpdateCheck>();
    inspectGgufModelMock.mockReturnValueOnce(inspectDeferred.promise);
    checkForUpdateMock.mockReturnValueOnce(updateDeferred.promise);

    const { container } = render(<App />);
    await act(async () => {
      await Promise.resolve();
    });

    const ggufForm = container.querySelectorAll('form')[1] as HTMLFormElement;
    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    const inspectButton = ggufForm.querySelector('button[type="submit"]') as HTMLButtonElement;
    const updateButton = Array.from(container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Procurar actualizações'),
    ) as HTMLButtonElement;

    // 1. Cancelar inspecção GGUF
    setInputValue(modelInput, '/modelos/lento.gguf');
    submitForm(ggufForm);
    expect(inspectButton.disabled).toBe(true);

    const cancelInspectBtn = Array.from(ggufForm.querySelectorAll('button')).find(
      (b) => b.textContent === 'Cancelar',
    ) as HTMLButtonElement;
    expect(cancelInspectBtn).toBeDefined();
    click(cancelInspectBtn);

    expect(inspectButton.disabled).toBe(false);
    expect(ggufForm.textContent).toContain('Inspecção cancelada');

    await act(async () => {
      inspectDeferred.resolve({
        kind: 'inspected',
        inspection: {
          path: '/modelos/lento.gguf',
          bytes: 128,
          digest_hex: 'a'.repeat(64),
          header: {
            ok: true,
            magic_ok: true,
            available_bytes: 128,
            version: 3,
            tensor_count: 1,
            metadata_kv_count: 1,
            error: null,
          },
        },
      });
      await inspectDeferred.promise;
    });
    expect(container.textContent).not.toContain('cabeçalho GGUF válido');

    // 2. Cancelar consulta de actualizações
    click(updateButton);
    expect(updateButton.disabled).toBe(true);

    const cancelUpdateBtn = Array.from(container.querySelectorAll('button')).find(
      (b) => b.textContent === 'Cancelar',
    ) as HTMLButtonElement;
    expect(cancelUpdateBtn).toBeDefined();
    click(cancelUpdateBtn);

    expect(updateButton.disabled).toBe(false);
    expect(container.textContent).toContain('Consulta de actualizações cancelada');

    await act(async () => {
      updateDeferred.resolve({ kind: 'no-release' });
      await updateDeferred.promise;
    });
    expect(container.textContent).not.toContain('Nenhuma versão publicada');
  });

  it('encerra estado ocupado e mostra cartão de falha com timeout quando inspectGgufModel ou checkForUpdate excedem o prazo', async () => {
    vi.useFakeTimers();
    try {
      loadVerifyMock.mockResolvedValueOnce({ verifyAttestation: vi.fn(), dispose: vi.fn() });
      inspectGgufModelMock.mockReturnValueOnce(createDeferred<InspectionResult>().promise);
      checkForUpdateMock.mockReturnValueOnce(createDeferred<UpdateCheck>().promise);

      const { container } = render(<App />);
      await act(async () => {
        await Promise.resolve();
      });

      const ggufForm = container.querySelectorAll('form')[1] as HTMLFormElement;
      const modelInput = container.querySelector('#model-path') as HTMLInputElement;
      const inspectButton = ggufForm.querySelector('button[type="submit"]') as HTMLButtonElement;
      const updateButton = Array.from(container.querySelectorAll('button')).find((b) =>
        b.textContent?.includes('Procurar actualizações'),
      ) as HTMLButtonElement;

      // 1. Timeout na consulta de actualizações (15s)
      click(updateButton);
      expect(updateButton.disabled).toBe(true);
      expect(checkForUpdateMock).toHaveBeenCalledWith(
        expect.objectContaining({ timeoutMs: UPDATE_CHECK_TIMEOUT_MS }),
      );

      await act(async () => {
        vi.advanceTimersByTime(UPDATE_CHECK_TIMEOUT_MS);
        await Promise.resolve();
      });
      expect(updateButton.disabled).toBe(false);
      expect(container.textContent).toContain('Não foi possível verificar actualizações');

      // 2. Timeout na inspecção GGUF (30s)
      setInputValue(modelInput, '/modelos/bloqueado.gguf');
      submitForm(ggufForm);
      expect(inspectButton.disabled).toBe(true);
      expect(inspectGgufModelMock).toHaveBeenCalledWith(
        '/modelos/bloqueado.gguf',
        expect.objectContaining({ timeoutMs: GGUF_INSPECT_TIMEOUT_MS }),
      );

      await act(async () => {
        vi.advanceTimersByTime(GGUF_INSPECT_TIMEOUT_MS);
        await Promise.resolve();
      });
      expect(inspectButton.disabled).toBe(false);
      expect(container.textContent).toContain('Não foi possível inspeccionar o modelo');
    } finally {
      vi.useRealTimers();
    }
  });

  it('não actualiza estado após desmontar enquanto inspectGgufModel ou checkForUpdate estão pendentes', async () => {
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    loadVerifyMock.mockResolvedValueOnce({ verifyAttestation: vi.fn(), dispose: vi.fn() });
    const inspectDeferred = createDeferred<InspectionResult>();
    const updateDeferred = createDeferred<UpdateCheck>();
    inspectGgufModelMock.mockReturnValueOnce(inspectDeferred.promise);
    checkForUpdateMock.mockReturnValueOnce(updateDeferred.promise);

    const { container } = render(<App />);
    await act(async () => {
      await Promise.resolve();
    });

    const ggufForm = container.querySelectorAll('form')[1] as HTMLFormElement;
    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    const updateButton = Array.from(container.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Procurar actualizações'),
    ) as HTMLButtonElement;

    setInputValue(modelInput, '/modelos/unmount.gguf');
    submitForm(ggufForm);
    click(updateButton);

    cleanupAll();

    await act(async () => {
      inspectDeferred.resolve({ kind: 'unavailable' });
      updateDeferred.resolve({ kind: 'no-release' });
      await Promise.all([inspectDeferred.promise, updateDeferred.promise]);
    });

    expect(consoleErrorSpy).not.toHaveBeenCalled();
    consoleErrorSpy.mockRestore();
  });

  it('ErrorBoundary envolve App e apresenta cartão de recuperação quando ocorre erro de renderização', () => {
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    const onReload = vi.fn();
    nativeInspectionAvailableMock.mockImplementation(() => {
      throw new Error('falha fatal na inicialização da UI');
    });

    const { container } = render(
      <ErrorBoundary onReload={onReload}>
        <App />
      </ErrorBoundary>,
    );

    const alertCard = container.querySelector('[role="alert"]');
    expect(alertCard).not.toBeNull();
    expect(alertCard!.textContent).toContain('Ocorreu um erro inesperado');
    expect(alertCard!.querySelector('pre.app-failure__detail')?.textContent).toBe(
      'falha fatal na inicialização da UI',
    );

    const reloadButton = Array.from(alertCard!.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Recarregar aplicação'),
    ) as HTMLButtonElement;
    click(reloadButton);
    expect(onReload).toHaveBeenCalledTimes(1);

    // Tentar novamente volta a montar App sem erro
    nativeInspectionAvailableMock.mockReset();
    nativeInspectionAvailableMock.mockReturnValue(true);
    loadVerifyMock.mockReturnValueOnce(createDeferred<VerifyApi>().promise);
    const retryButton = Array.from(alertCard!.querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Tentar novamente'),
    ) as HTMLButtonElement;
    click(retryButton);

    expect(container.querySelector('h1')?.textContent).toBe('Verificação de atestações');
    consoleErrorSpy.mockRestore();
  });
});
