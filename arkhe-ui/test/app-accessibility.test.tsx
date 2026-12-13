import { LiveAnnouncerProvider } from '@arkhe/ui';
import { act } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type {
  FilePickResult,
  GgufFileDropHandlers,
  InspectGgufOptions,
  InspectionResult,
  ModelAttestationResult,
} from '../src/app/gguf-adapter';
import type {
  CheckForUpdateOptions,
  UpdateInstallResult,
  UpdateCheck,
  UpdateDownloadProgress,
  UpdateInfo,
} from '../src/app/updater-adapter';
import type { AttestationReport, VerifyApi } from '../src/app/verify-adapter';
import { cleanupAll, click, render } from './render';

function must<T>(value: T | null | undefined): T {
  if (value == null) {
    throw new Error('Expected element to exist');
  }
  return value;
}

const loadVerifyMock = vi.fn<() => Promise<VerifyApi>>();
const nativeInspectionAvailableMock = vi.fn<() => boolean>();
const inspectGgufModelMock =
  vi.fn<(path: string, options?: InspectGgufOptions) => Promise<InspectionResult>>();
const pickGgufModelFileMock = vi.fn<() => Promise<FilePickResult>>();
const subscribeGgufFileDropMock = vi.fn<(handlers: GgufFileDropHandlers) => () => void>();
const verifyModelAttestationMock =
  vi.fn<(path: string, att: string, tr: string) => Promise<ModelAttestationResult>>();
const updaterRuntimeAvailableMock = vi.fn<() => boolean>();
const checkForUpdateMock = vi.fn<(options?: CheckForUpdateOptions) => Promise<UpdateCheck>>();
const installUpdateMock =
  vi.fn<
    (
      info: UpdateInfo,
      onProgress?: (progress: UpdateDownloadProgress) => void,
    ) => Promise<UpdateInstallResult>
  >();

vi.mock('../src/app/verify-adapter', () => ({
  loadVerify: () => loadVerifyMock(),
}));

vi.mock('../src/app/gguf-adapter', () => ({
  nativeInspectionAvailable: () => nativeInspectionAvailableMock(),
  inspectGgufModel: (path: string, options?: InspectGgufOptions) =>
    inspectGgufModelMock(path, options),
  pickGgufModelFile: () => pickGgufModelFileMock(),
  subscribeGgufFileDrop: (handlers: GgufFileDropHandlers) => subscribeGgufFileDropMock(handlers),
  verifyModelAttestation: (path: string, att: string, tr: string) =>
    verifyModelAttestationMock(path, att, tr),
}));

vi.mock('../src/app/updater-adapter', () => ({
  updaterRuntimeAvailable: () => updaterRuntimeAvailableMock(),
  checkForUpdate: (options?: CheckForUpdateOptions) => checkForUpdateMock(options),
  installUpdate: (info: UpdateInfo, onProgress?: (progress: UpdateDownloadProgress) => void) =>
    installUpdateMock(info, onProgress),
}));

import {
  DesktopApp,
  GGUF_INSPECT_TIMEOUT_MS,
  UPDATE_CHECK_TIMEOUT_MS,
} from '../src/app/DesktopApp';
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

    const { container } = render(<DesktopApp />);
    const badgeRow = container.querySelector('.app__badge-row');
    expect(badgeRow).not.toBeNull();
    expect(must(badgeRow).getAttribute('role')).toBe('status');
    expect(must(badgeRow).getAttribute('aria-live')).toBe('polite');
    expect(must(badgeRow).getAttribute('aria-atomic')).toBe('true');
    expect(must(badgeRow).textContent).toContain('Verificador local: carregando');

    await act(async () => {
      readyDeferred.resolve({
        verifyAttestation: async () => ({
          ok: true,
          sha256: true,
          signature: true,
          inclusion: true,
          quorum: true,
          consistency: null,
          set: null,
          error: null,
        }),
        verifyOvbBundle: vi.fn(async () => ({
          ok: true,
          verdictKind: 'verified' as const,
          passedPhases: 0,
          totalPhases: 0,
          passedChecks: 0,
          totalChecks: 0,
          phases: [],
          receipts: [],
          metadata: {
            formatVersion: 2,
            bundleId: '',
            algorithm: '',
            mmrRoot: '',
            computedMmrRoot: '',
            wasmDigest: null,
            policyDigest: null,
            receiptCount: 0,
            archiveBytes: 0,
          },
          error: null,
        })),
        tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
        validateTrustRoot: vi.fn(async () => ({
          ok: true,
          keyCount: 1,
          fingerprints: [],
          error: null,
        })),
        dispose: vi.fn(),
      });
      await readyDeferred.promise;
    });

    expect(container.querySelector('.app__badge-row')).toBe(badgeRow);
    expect(must(badgeRow).textContent).toContain('Verificador local: pronto');

    const failedDeferred = createDeferred<VerifyApi>();
    loadVerifyMock.mockReturnValueOnce(failedDeferred.promise);

    const second = render(<DesktopApp />);
    const secondBadgeRow = must(second.container.querySelector('.app__badge-row'));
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
    expect(must(alertCard).textContent).toContain('Não foi possível carregar o verificador local');
    const trigger = must(alertCard).querySelector<HTMLButtonElement>('.app-tech-details__trigger');
    expect(trigger).not.toBeNull();
    expect(must(trigger).getAttribute('aria-expanded')).toBe('false');
    const panel = must(alertCard).querySelector<HTMLDivElement>('.app-tech-details__panel');
    expect(must(panel).hidden).toBe(true);
    click(must(trigger));
    expect(must(trigger).getAttribute('aria-expanded')).toBe('true');
    expect(must(panel).hidden).toBe(false);
    const detail = must(alertCard).querySelector<HTMLPreElement>('pre.app-failure__detail');
    expect(detail).not.toBeNull();
    expect(must(detail).textContent).toBe('wasm load failed');
    const retryButton = Array.from(must(alertCard).querySelectorAll('button')).find((button) =>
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

    const { container } = render(<DesktopApp />);
    const attestationForm = container.querySelector('main form') as HTMLFormElement;
    const badgeRow = must(container.querySelector('.app__badge-row'));
    const wasmHint = must(
      container.querySelector('main span.app__hint[role="status"][aria-live="polite"]'),
    );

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
    expect(must(alertCard).textContent).toContain('Não foi possível carregar o verificador local');

    const trigger = must(
      must(alertCard).querySelector<HTMLButtonElement>('.app-tech-details__trigger'),
    );
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
    click(trigger);
    expect(trigger.getAttribute('aria-expanded')).toBe('true');

    const detail = must(must(alertCard).querySelector<HTMLPreElement>('pre.app-failure__detail'));
    expect(detail.textContent).toBe('Failed to fetch arkhe_verify_wasm_bg.wasm (HTTP 404)');
    expect(detail.getAttribute('tabindex')).toBe('0');
    expect(detail.getAttribute('role')).toBe('region');
    expect(detail.getAttribute('aria-label')).toContain('Detalhes técnicos');
    detail.focus();
    expect(document.activeElement).toBe(detail);

    const retryButton = Array.from(must(alertCard).querySelectorAll('button')).find((button) =>
      button.textContent?.includes('Tentar novamente'),
    ) as HTMLButtonElement;
    expect(retryButton).toBeDefined();

    // Tentar novamente volta para o estado loading com aria-busy="true"
    click(retryButton);

    expect(loadVerifyMock).toHaveBeenCalledTimes(2);
    expect(container.querySelector('[role="alert"]')).toBeNull();
    expect(attestationForm.getAttribute('aria-busy')).toBe('true');
    expect(badgeRow.textContent).toContain('Verificador local: carregando');
    expect(wasmHint.textContent).toBe('Carregando o verificador local…');

    // Segunda tentativa resolve -> volta para ready e habilita verificação
    await act(async () => {
      secondAttempt.resolve({
        verifyAttestation: async () => ({
          ok: true,
          sha256: true,
          signature: true,
          inclusion: true,
          quorum: true,
          consistency: null,
          set: null,
          error: null,
        }),
        verifyOvbBundle: vi.fn(async () => ({
          ok: true,
          verdictKind: 'verified' as const,
          passedPhases: 0,
          totalPhases: 0,
          passedChecks: 0,
          totalChecks: 0,
          phases: [],
          receipts: [],
          metadata: {
            formatVersion: 2,
            bundleId: '',
            algorithm: '',
            mmrRoot: '',
            computedMmrRoot: '',
            wasmDigest: null,
            policyDigest: null,
            receiptCount: 0,
            archiveBytes: 0,
          },
          error: null,
        })),
        tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
        validateTrustRoot: vi.fn(async () => ({
          ok: true,
          keyCount: 1,
          fingerprints: [],
          error: null,
        })),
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
    setInputValue(trustRootInput, '');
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

    const { container } = render(<DesktopApp />);

    await act(async () => {
      emptyErrorAttempt.reject(new Error('   '));
      await emptyErrorAttempt.promise.catch(() => {});
    });

    const detail = container.querySelector<HTMLPreElement>(
      '[role="alert"] pre.app-failure__detail',
    );
    expect(detail).not.toBeNull();
    expect(must(detail).textContent).toBe('Sem detalhes técnicos adicionais.');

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
    expect(must(secondDetail).textContent).toBe('falha de rede sem Error');
  });

  it('mantém os hints de carregamento montados como regiões live e actualiza aria-busy em cada fluxo', async () => {
    const wasmDeferred = createDeferred<VerifyApi>();
    const inspectDeferred = createDeferred<InspectionResult>();
    const updateDeferred = createDeferred<UpdateCheck>();

    loadVerifyMock.mockReturnValueOnce(wasmDeferred.promise);
    inspectGgufModelMock.mockReturnValueOnce(inspectDeferred.promise);
    checkForUpdateMock.mockReturnValueOnce(updateDeferred.promise);

    const { container } = render(<DesktopApp />);

    // Fluxo 1: Verificação
    const attestationForm = container.querySelector('main form') as HTMLFormElement;
    const wasmHint = must(
      container.querySelector('main span.app__hint[role="status"][aria-live="polite"]'),
    );
    expect(attestationForm.getAttribute('aria-busy')).toBe('true');
    expect(wasmHint.textContent).toBe('Carregando o verificador local…');

    const verifyDeferred = createDeferred<AttestationReport>();
    await act(async () => {
      wasmDeferred.resolve({
        verifyAttestation: () => verifyDeferred.promise,
        verifyOvbBundle: vi.fn(async () => ({
          ok: true,
          verdictKind: 'verified' as const,
          passedPhases: 0,
          totalPhases: 0,
          passedChecks: 0,
          totalChecks: 0,
          phases: [],
          receipts: [],
          metadata: {
            formatVersion: 2,
            bundleId: '',
            algorithm: '',
            mmrRoot: '',
            computedMmrRoot: '',
            wasmDigest: null,
            policyDigest: null,
            receiptCount: 0,
            archiveBytes: 0,
          },
          error: null,
        })),
        tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
        validateTrustRoot: vi.fn(async () => ({
          ok: true,
          keyCount: 1,
          fingerprints: [],
          error: null,
        })),
        dispose: vi.fn(),
      });
      await wasmDeferred.promise;
    });

    expect(attestationForm.getAttribute('aria-busy')).toBe('false');
    expect(wasmHint.isConnected).toBe(true);
    expect(wasmHint.textContent).toBe('');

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
    expect(wasmHint.textContent).toBe('Verificando a atestação…');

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
    click(must(container.querySelector('[data-testid="nav-gguf"]')));
    const ggufForm = container.querySelector('main form') as HTMLFormElement;
    const ggufHint = must(
      container.querySelector('main span.app__hint[role="status"][aria-live="polite"]'),
    );
    expect(ggufForm.getAttribute('aria-busy')).toBe('false');
    expect(ggufHint.textContent).toBe('');

    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    setInputValue(modelInput, '/modelos/teste.gguf');
    submitForm(ggufForm);

    expect(ggufForm.getAttribute('aria-busy')).toBe('true');
    expect(ggufHint.textContent).toBe('Lendo o arquivo…');

    await act(async () => {
      inspectDeferred.resolve({ kind: 'unavailable' });
      await inspectDeferred.promise;
    });

    expect(ggufForm.getAttribute('aria-busy')).toBe('false');
    expect(ggufHint.isConnected).toBe(true);
    expect(ggufHint.textContent).toBe('');

    // Fluxo 3: Actualizações
    click(must(container.querySelector('[data-testid="nav-updates"]')));
    const updateButton = Array.from(container.querySelectorAll('main button')).find((button) =>
      button.textContent?.includes('Procurar atualizações'),
    ) as HTMLButtonElement;
    const updateHint = must(
      container.querySelector('main span.app__hint[role="status"][aria-live="polite"]'),
    );
    expect(updateButton.getAttribute('aria-busy')).toBe('false');
    expect(updateHint.textContent).toBe('');

    click(updateButton);

    expect(updateButton.getAttribute('aria-busy')).toBe('true');
    expect(updateHint.textContent).toBe('Verificando atualizações…');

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
    loadVerifyMock.mockResolvedValueOnce({
      verifyAttestation,
      verifyOvbBundle: vi.fn(async () => ({
        ok: true,
        verdictKind: 'verified' as const,
        passedPhases: 0,
        totalPhases: 0,
        passedChecks: 0,
        totalChecks: 0,
        phases: [],
        receipts: [],
        metadata: {
          formatVersion: 2,
          bundleId: '',
          algorithm: '',
          mmrRoot: '',
          computedMmrRoot: '',
          wasmDigest: null,
          policyDigest: null,
          receiptCount: 0,
          archiveBytes: 0,
        },
        error: null,
      })),
      tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
      validateTrustRoot: vi.fn(async () => ({
        ok: true,
        keyCount: 1,
        fingerprints: [],
        error: null,
      })),
      dispose: vi.fn(),
    });
    inspectGgufModelMock.mockResolvedValueOnce({
      kind: 'failed',
      message: `erro-gguf: ${'y'.repeat(160)}`,
    });
    checkForUpdateMock.mockResolvedValueOnce({
      kind: 'failed',
      message: `erro-updater: ${'z'.repeat(160)}`,
    });

    const { container } = render(<DesktopApp />);
    await flushMicrotasks();

    // 1. Falha de atestação
    const attestationForm = container.querySelector('main form') as HTMLFormElement;
    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    const trustRootInput = container.querySelector('#trust-root') as HTMLTextAreaElement;
    setInputValue(attestationInput, '{"broken":true}');
    setInputValue(trustRootInput, '["abcd"]');
    await act(async () => {
      attestationForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    const verifyTrigger = must(
      container.querySelector<HTMLButtonElement>('.app-tech-details__trigger'),
    );
    expect(verifyTrigger.getAttribute('aria-expanded')).toBe('false');
    click(verifyTrigger);
    expect(verifyTrigger.getAttribute('aria-expanded')).toBe('true');
    const verifyDetail = must(container.querySelector<HTMLPreElement>('pre.app-failure__detail'));
    expect(verifyDetail.textContent).toContain('erro-attestation:');
    expect(verifyDetail.getAttribute('tabindex')).toBe('0');
    expect(verifyDetail.getAttribute('role')).toBe('region');
    expect(verifyDetail.getAttribute('aria-label')).toContain('Detalhes técnicos');
    verifyDetail.focus();
    expect(document.activeElement).toBe(verifyDetail);

    // 2. Falha de inspeção GGUF
    click(must(container.querySelector('[data-testid="nav-gguf"]')));
    const ggufForm = container.querySelector('main form') as HTMLFormElement;
    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    setInputValue(modelInput, '/modelos/inexistente.gguf');
    submitForm(ggufForm);
    await flushMicrotasks();

    const ggufTrigger = must(
      container.querySelector<HTMLButtonElement>('.app-tech-details__trigger'),
    );
    expect(ggufTrigger.getAttribute('aria-expanded')).toBe('false');
    click(ggufTrigger);
    expect(ggufTrigger.getAttribute('aria-expanded')).toBe('true');
    const ggufDetail = must(container.querySelector<HTMLPreElement>('pre.app-failure__detail'));
    expect(ggufDetail.textContent).toContain('erro-gguf:');
    expect(ggufDetail.getAttribute('tabindex')).toBe('0');
    expect(ggufDetail.getAttribute('role')).toBe('region');
    expect(ggufDetail.getAttribute('aria-label')).toContain('Detalhes técnicos');
    ggufDetail.focus();
    expect(document.activeElement).toBe(ggufDetail);

    // 3. Falha de atualizações
    click(must(container.querySelector('[data-testid="nav-updates"]')));
    const updateButton = Array.from(container.querySelectorAll('main button')).find((b) =>
      b.textContent?.includes('Procurar atualizações'),
    ) as HTMLButtonElement;
    click(updateButton);
    await flushMicrotasks();

    const updateTrigger = must(
      container.querySelector<HTMLButtonElement>('.app-tech-details__trigger'),
    );
    expect(updateTrigger.getAttribute('aria-expanded')).toBe('false');
    click(updateTrigger);
    expect(updateTrigger.getAttribute('aria-expanded')).toBe('true');
    const updateDetail = must(container.querySelector<HTMLPreElement>('pre.app-failure__detail'));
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

    loadVerifyMock.mockResolvedValueOnce({
      verifyAttestation,
      verifyOvbBundle: vi.fn(async () => ({
        ok: true,
        verdictKind: 'verified' as const,
        passedPhases: 0,
        totalPhases: 0,
        passedChecks: 0,
        totalChecks: 0,
        phases: [],
        receipts: [],
        metadata: {
          formatVersion: 2,
          bundleId: '',
          algorithm: '',
          mmrRoot: '',
          computedMmrRoot: '',
          wasmDigest: null,
          policyDigest: null,
          receiptCount: 0,
          archiveBytes: 0,
        },
        error: null,
      })),
      tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
      validateTrustRoot: vi.fn(async () => ({
        ok: true,
        keyCount: 1,
        fingerprints: [],
        error: null,
      })),
      dispose: vi.fn(),
    });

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

    const { container } = render(<DesktopApp />);

    const main = must(container.querySelector('main'));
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

    // ReportCard: verified -> repetição idêntica -> partial -> error -> failure (alert)
    await act(async () => {
      attestationForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Verificada');
    expect(reportLive.textContent).toBe(
      'Resultado: Verificada. Todas as quatro verificações passaram com sucesso.',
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
      'Resultado: Verificada. Todas as quatro verificações passaram com sucesso.',
    );

    await act(async () => {
      attestationForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Parcial');
    expect(reportLive.textContent).toContain('Resultado: Parcial.');

    await act(async () => {
      attestationForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(container.textContent).toContain('Rejeitada');
    expect(reportLive.textContent).toContain('Resultado: Rejeitada.');

    const reportHeading = must(
      Array.from(container.querySelectorAll('h2')).find(
        (heading) => heading.textContent === 'Resultado',
      ),
    );
    expect(reportHeading.closest('[role="status"], [aria-live]')).toBeNull();

    // Erro de verificação usa role="alert" e limpa a região status para evitar anúncio duplicado
    await act(async () => {
      attestationForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    expect(reportLive.textContent).toBe('');
    expect(container.querySelector('[role="alert"]')?.textContent).toContain(
      'Não foi possível verificar a atestação',
    );

    // GGUF view
    click(must(container.querySelector('[data-testid="nav-gguf"]')));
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
    expect(inspectionLive.textContent).toBe('Inspeção do modelo: cabeçalho GGUF válido.');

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
    expect(inspectionLive.textContent).toBe('Inspeção do modelo: cabeçalho recusado.');

    submitForm(ggufForm);
    await flushMicrotasks();
    expect(inspectionLive.textContent).toBe('Inspeção indisponível no navegador.');

    submitForm(ggufForm);
    await flushMicrotasks();
    expect(inspectionLive.textContent).toBe('');

    // Updates view
    click(must(container.querySelector('[data-testid="nav-updates"]')));
    const updateButton = Array.from(container.querySelectorAll('main button')).find((button) =>
      button.textContent?.includes('Procurar atualizações'),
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
    expect(updateLive.textContent).toContain('Atualização disponível: versão 0.2.0.');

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
    expect(updateLive.textContent).toContain('Aplicativo atualizado');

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

    const { container } = render(<DesktopApp />);
    expect(container.querySelector('[data-slot="theme-toggle"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-verify"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="nav-gguf"]')).toBeNull();
    expect(container.querySelector('[data-testid="nav-updates"]')).toBeNull();

    const notes = container.querySelectorAll('p.app__capability-note[role="note"]');
    expect(notes).toHaveLength(1);
    expect(notes[0].textContent).toContain('aplicativo desktop');
    expect(container.textContent).not.toContain('npm run tauri:dev');
    expect(container.textContent).not.toContain('Procurar atualizações');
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
      verifyOvbBundle: vi.fn(async () => ({
        ok: true,
        verdictKind: 'verified' as const,
        passedPhases: 0,
        totalPhases: 0,
        passedChecks: 0,
        totalChecks: 0,
        phases: [],
        receipts: [],
        metadata: {
          formatVersion: 2,
          bundleId: '',
          algorithm: '',
          mmrRoot: '',
          computedMmrRoot: '',
          wasmDigest: null,
          policyDigest: null,
          receiptCount: 0,
          archiveBytes: 0,
        },
        error: null,
      })),
      tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
      validateTrustRoot: vi.fn(async () => ({
        ok: true,
        keyCount: 1,
        fingerprints: [],
        error: null,
      })),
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

    const { container } = render(<DesktopApp />);
    await flushMicrotasks();

    click(must(container.querySelector('[data-testid="nav-updates"]')));

    const updateButton = Array.from(container.querySelectorAll('main button')).find((button) =>
      button.textContent?.includes('Procurar atualizações'),
    ) as HTMLButtonElement;

    click(updateButton);
    await flushMicrotasks();

    const alertCard = container.querySelector('[role="alert"]');
    expect(alertCard).not.toBeNull();
    expect(alertCard?.textContent).toContain('sistema operacional');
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
      'Não foi possível contatar o serviço de atualizações.',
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
      verifyOvbBundle: vi.fn(async () => ({
        ok: true,
        verdictKind: 'verified' as const,
        passedPhases: 0,
        totalPhases: 0,
        passedChecks: 0,
        totalChecks: 0,
        phases: [],
        receipts: [],
        metadata: {
          formatVersion: 2,
          bundleId: '',
          algorithm: '',
          mmrRoot: '',
          computedMmrRoot: '',
          wasmDigest: null,
          policyDigest: null,
          receiptCount: 0,
          archiveBytes: 0,
        },
        error: null,
      })),
      tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
      validateTrustRoot: vi.fn(async () => ({
        ok: true,
        keyCount: 1,
        fingerprints: [],
        error: null,
      })),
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

    const { container } = render(<DesktopApp />);
    await flushMicrotasks();

    // Carregar exemplo na vista de verificação
    const sampleButton = Array.from(container.querySelectorAll('main button')).find((b) =>
      b.textContent?.includes('Carregar exemplo'),
    ) as HTMLButtonElement;
    click(sampleButton);
    await flushMicrotasks();

    // Alternar para Modelo GGUF e escolher arquivo
    click(must(container.querySelector('[data-testid="nav-gguf"]')));
    const pickButton = Array.from(container.querySelectorAll('main button')).find((b) =>
      b.textContent?.includes('Selecionar arquivo…'),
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
    expect(container.textContent).toContain('copiado');

    const linkedButton = Array.from(container.querySelectorAll('main button')).find((b) =>
      b.textContent?.includes('Verificar atestação deste modelo'),
    ) as HTMLButtonElement;
    expect(linkedButton.disabled).toBe(false);

    click(linkedButton);
    await flushMicrotasks();
    expect(container.textContent).toContain('Ligação modelo-atestação: Verificada');
    expect(container.textContent).toContain('4/4 estágios');

    click(linkedButton);
    await flushMicrotasks();
    expect(container.textContent).toContain('Ligação modelo-atestação: Rejeitada');
    expect(container.textContent).toContain(
      'link: o modelo não tem o digest que a atestação declara',
    );

    // Fora do Tauri, o fluxo GGUF fica oculto
    nativeInspectionAvailableMock.mockReturnValueOnce(false);
    updaterRuntimeAvailableMock.mockReturnValueOnce(false);
    loadVerifyMock.mockReturnValueOnce(createDeferred<VerifyApi>().promise);
    const browserRender = render(<DesktopApp />);
    expect(browserRender.container.querySelector('[data-testid="nav-gguf"]')).toBeNull();
  });

  it('termina o worker via dispose() e ignora respostas tardias quando desmontado durante uma verificação', async () => {
    const verifyDeferred = createDeferred<AttestationReport>();
    const dispose = vi.fn();
    loadVerifyMock.mockResolvedValueOnce({
      verifyAttestation: () => verifyDeferred.promise,
      verifyOvbBundle: vi.fn(async () => ({
        ok: true,
        verdictKind: 'verified' as const,
        passedPhases: 0,
        totalPhases: 0,
        passedChecks: 0,
        totalChecks: 0,
        phases: [],
        receipts: [],
        metadata: {
          formatVersion: 2,
          bundleId: '',
          algorithm: '',
          mmrRoot: '',
          computedMmrRoot: '',
          wasmDigest: null,
          policyDigest: null,
          receiptCount: 0,
          archiveBytes: 0,
        },
        error: null,
      })),
      tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
      validateTrustRoot: vi.fn(async () => ({
        ok: true,
        keyCount: 1,
        fingerprints: [],
        error: null,
      })),
      dispose,
    });

    const { container } = render(<DesktopApp />);
    await flushMicrotasks();

    const attestationForm = container.querySelector('main form') as HTMLFormElement;
    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    const trustRootInput = container.querySelector('#trust-root') as HTMLTextAreaElement;
    setInputValue(attestationInput, '{"ok":true}');
    setInputValue(trustRootInput, '["abcd"]');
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

  it('mantém Verificar desactivado com trust root vazio e mostra validação inline com aria-invalid ao perder foco', async () => {
    loadVerifyMock.mockResolvedValueOnce({
      verifyAttestation: vi.fn(),
      verifyOvbBundle: vi.fn(async () => ({
        ok: true,
        verdictKind: 'verified' as const,
        passedPhases: 0,
        totalPhases: 0,
        passedChecks: 0,
        totalChecks: 0,
        phases: [],
        receipts: [],
        metadata: {
          formatVersion: 2,
          bundleId: '',
          algorithm: '',
          mmrRoot: '',
          computedMmrRoot: '',
          wasmDigest: null,
          policyDigest: null,
          receiptCount: 0,
          archiveBytes: 0,
        },
        error: null,
      })),
      tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
      dispose: vi.fn(),
    } as unknown as VerifyApi);

    const { container } = render(<DesktopApp />);
    await act(async () => {
      await Promise.resolve();
    });

    const disclosureBtn = must(
      Array.from(container.querySelectorAll('button')).find((b) =>
        b.textContent?.includes('Editar JSON manualmente'),
      ),
    );
    click(disclosureBtn);

    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    const trustRootInput = container.querySelector('#trust-root') as HTMLTextAreaElement;
    const verifyButton = container.querySelector('button[type="submit"]') as HTMLButtonElement;

    setInputValue(attestationInput, '{"ok":true}');
    setInputValue(trustRootInput, '');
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
    expect(trustRootError?.textContent).toContain('raiz de confiança em JSON');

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
    loadVerifyMock.mockResolvedValueOnce({
      verifyAttestation,
      verifyOvbBundle: vi.fn(async () => ({
        ok: true,
        verdictKind: 'verified' as const,
        passedPhases: 0,
        totalPhases: 0,
        passedChecks: 0,
        totalChecks: 0,
        phases: [],
        receipts: [],
        metadata: {
          formatVersion: 2,
          bundleId: '',
          algorithm: '',
          mmrRoot: '',
          computedMmrRoot: '',
          wasmDigest: null,
          policyDigest: null,
          receiptCount: 0,
          archiveBytes: 0,
        },
        error: null,
      })),
      tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
      validateTrustRoot: vi.fn(async () => ({
        ok: true,
        keyCount: 1,
        fingerprints: [],
        error: null,
      })),
      dispose: vi.fn(),
    });

    inspectGgufModelMock
      .mockResolvedValueOnce({ kind: 'failed', message: 'ENOENT' })
      .mockResolvedValueOnce({ kind: 'failed', message: 'ENOENT 2' });

    checkForUpdateMock
      .mockResolvedValueOnce({ kind: 'failed', message: 'relay offline' })
      .mockResolvedValueOnce({ kind: 'no-release' });

    const { container } = render(<DesktopApp />);
    await act(async () => {
      await Promise.resolve();
    });

    const attestationForm = container.querySelector('main form') as HTMLFormElement;
    const attestationInput = container.querySelector('#attestation') as HTMLTextAreaElement;
    const trustRootInput = container.querySelector('#trust-root') as HTMLTextAreaElement;

    // 1. Falha de verificação -> Tentar novamente recupera; se falhar de novo, Limpar fecha o cartão
    setInputValue(attestationInput, '{"ok":true}');
    setInputValue(trustRootInput, '["abcd"]');
    await act(async () => {
      attestationForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    const verifyAlert = must(container.querySelector('[role="alert"]'));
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

    // 2. Falha de inspeção GGUF -> Tentar novamente re-executa e Limpar fecha o cartão
    click(must(container.querySelector('[data-testid="nav-gguf"]')));
    const ggufForm = container.querySelector('main form') as HTMLFormElement;
    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    setInputValue(modelInput, '/modelos/em-falta.gguf');
    await act(async () => {
      ggufForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
      await Promise.resolve();
    });
    const ggufAlert = must(container.querySelector('[role="alert"]'));
    expect(ggufAlert.textContent).toContain('Não foi possível inspecionar o modelo');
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

    // 3. Falha de atualizações -> Limpar fecha e Tentar novamente volta a consultar
    click(must(container.querySelector('[data-testid="nav-updates"]')));
    const updateButton = Array.from(container.querySelectorAll('main button')).find((b) =>
      b.textContent?.includes('Procurar atualizações'),
    ) as HTMLButtonElement;
    await act(async () => {
      updateButton.click();
      await Promise.resolve();
    });
    const updateAlert = must(container.querySelector('[role="alert"]'));
    expect(updateAlert.textContent).toContain('Não foi possível verificar atualizações');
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
    loadVerifyMock.mockResolvedValueOnce({
      verifyAttestation: vi.fn(),
      verifyOvbBundle: vi.fn(async () => ({
        ok: true,
        verdictKind: 'verified' as const,
        passedPhases: 0,
        totalPhases: 0,
        passedChecks: 0,
        totalChecks: 0,
        phases: [],
        receipts: [],
        metadata: {
          formatVersion: 2,
          bundleId: '',
          algorithm: '',
          mmrRoot: '',
          computedMmrRoot: '',
          wasmDigest: null,
          policyDigest: null,
          receiptCount: 0,
          archiveBytes: 0,
        },
        error: null,
      })),
      tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
      validateTrustRoot: vi.fn(async () => ({
        ok: true,
        keyCount: 1,
        fingerprints: [],
        error: null,
      })),
      dispose: vi.fn(),
    });
    const inspectDeferred = createDeferred<InspectionResult>();
    const updateDeferred = createDeferred<UpdateCheck>();
    inspectGgufModelMock.mockReturnValueOnce(inspectDeferred.promise);
    checkForUpdateMock.mockReturnValueOnce(updateDeferred.promise);

    const { container } = render(<DesktopApp />);
    await act(async () => {
      await Promise.resolve();
    });

    // 1. Cancelar inspeção GGUF
    click(must(container.querySelector('[data-testid="nav-gguf"]')));
    const ggufForm = container.querySelector('main form') as HTMLFormElement;
    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    const inspectButton = ggufForm.querySelector('button[type="submit"]') as HTMLButtonElement;

    setInputValue(modelInput, '/modelos/lento.gguf');
    submitForm(ggufForm);
    expect(inspectButton.disabled).toBe(true);

    const cancelInspectBtn = Array.from(ggufForm.querySelectorAll('button')).find(
      (b) => b.textContent === 'Cancelar',
    ) as HTMLButtonElement;
    expect(cancelInspectBtn).toBeDefined();
    click(cancelInspectBtn);

    expect(inspectButton.disabled).toBe(false);
    expect(ggufForm.textContent).toContain('Inspeção cancelada');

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

    // 2. Cancelar consulta de atualizações
    click(must(container.querySelector('[data-testid="nav-updates"]')));
    const updateButton = Array.from(container.querySelectorAll('main button')).find((b) =>
      b.textContent?.includes('Procurar atualizações'),
    ) as HTMLButtonElement;
    click(updateButton);
    expect(updateButton.disabled).toBe(true);

    const cancelUpdateBtn = Array.from(container.querySelectorAll('button')).find(
      (b) => b.textContent === 'Cancelar',
    ) as HTMLButtonElement;
    expect(cancelUpdateBtn).toBeDefined();
    click(cancelUpdateBtn);

    expect(updateButton.disabled).toBe(false);
    expect(container.textContent).toContain('Consulta de atualizações cancelada');

    await act(async () => {
      updateDeferred.resolve({ kind: 'no-release' });
      await updateDeferred.promise;
    });
    expect(container.textContent).not.toContain('Nenhuma versão publicada');
  });

  it('encerra estado ocupado e mostra cartão de falha com timeout quando inspectGgufModel ou checkForUpdate excedem o prazo', async () => {
    vi.useFakeTimers();
    try {
      loadVerifyMock.mockResolvedValueOnce({
        verifyAttestation: vi.fn(),
        verifyOvbBundle: vi.fn(async () => ({
          ok: true,
          verdictKind: 'verified' as const,
          passedPhases: 0,
          totalPhases: 0,
          passedChecks: 0,
          totalChecks: 0,
          phases: [],
          receipts: [],
          metadata: {
            formatVersion: 2,
            bundleId: '',
            algorithm: '',
            mmrRoot: '',
            computedMmrRoot: '',
            wasmDigest: null,
            policyDigest: null,
            receiptCount: 0,
            archiveBytes: 0,
          },
          error: null,
        })),
        tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
        validateTrustRoot: vi.fn(async () => ({
          ok: true,
          keyCount: 1,
          fingerprints: [],
          error: null,
        })),
        dispose: vi.fn(),
      });
      inspectGgufModelMock.mockReturnValueOnce(createDeferred<InspectionResult>().promise);
      checkForUpdateMock.mockReturnValueOnce(createDeferred<UpdateCheck>().promise);

      const { container } = render(<DesktopApp />);
      await act(async () => {
        await Promise.resolve();
      });

      // 1. Timeout na consulta de atualizações (15s)
      click(must(container.querySelector('[data-testid="nav-updates"]')));
      const updateButton = Array.from(container.querySelectorAll('main button')).find((b) =>
        b.textContent?.includes('Procurar atualizações'),
      ) as HTMLButtonElement;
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
      expect(container.textContent).toContain('Não foi possível verificar atualizações');

      // 2. Timeout na inspeção GGUF (30s)
      click(must(container.querySelector('[data-testid="nav-gguf"]')));
      const ggufForm = container.querySelector('main form') as HTMLFormElement;
      const modelInput = container.querySelector('#model-path') as HTMLInputElement;
      const inspectButton = ggufForm.querySelector('button[type="submit"]') as HTMLButtonElement;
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
      expect(container.textContent).toContain('Não foi possível inspecionar o modelo');
    } finally {
      vi.useRealTimers();
    }
  });

  it('não actualiza estado após desmontar enquanto inspectGgufModel ou checkForUpdate estão pendentes', async () => {
    const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    loadVerifyMock.mockResolvedValueOnce({
      verifyAttestation: vi.fn(),
      verifyOvbBundle: vi.fn(async () => ({
        ok: true,
        verdictKind: 'verified' as const,
        passedPhases: 0,
        totalPhases: 0,
        passedChecks: 0,
        totalChecks: 0,
        phases: [],
        receipts: [],
        metadata: {
          formatVersion: 2,
          bundleId: '',
          algorithm: '',
          mmrRoot: '',
          computedMmrRoot: '',
          wasmDigest: null,
          policyDigest: null,
          receiptCount: 0,
          archiveBytes: 0,
        },
        error: null,
      })),
      tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
      validateTrustRoot: vi.fn(async () => ({
        ok: true,
        keyCount: 1,
        fingerprints: [],
        error: null,
      })),
      dispose: vi.fn(),
    });
    const inspectDeferred = createDeferred<InspectionResult>();
    const updateDeferred = createDeferred<UpdateCheck>();
    inspectGgufModelMock.mockReturnValueOnce(inspectDeferred.promise);
    checkForUpdateMock.mockReturnValueOnce(updateDeferred.promise);

    const { container } = render(<DesktopApp />);
    await act(async () => {
      await Promise.resolve();
    });

    click(must(container.querySelector('[data-testid="nav-gguf"]')));
    const ggufForm = container.querySelector('main form') as HTMLFormElement;
    const modelInput = container.querySelector('#model-path') as HTMLInputElement;
    setInputValue(modelInput, '/modelos/unmount.gguf');
    submitForm(ggufForm);

    click(must(container.querySelector('[data-testid="nav-updates"]')));
    const updateButton = Array.from(container.querySelectorAll('main button')).find((b) =>
      b.textContent?.includes('Procurar atualizações'),
    ) as HTMLButtonElement;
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
        <DesktopApp />
      </ErrorBoundary>,
    );

    const alertCard = container.querySelector('[role="alert"]');
    expect(alertCard).not.toBeNull();
    expect(must(alertCard).textContent).toContain('Ocorreu um erro inesperado');
    expect(must(alertCard).querySelector('pre.app-failure__detail')?.textContent).toBe(
      'falha fatal na inicialização da UI',
    );

    const reloadButton = Array.from(must(alertCard).querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Recarregar aplicativo'),
    ) as HTMLButtonElement;
    click(reloadButton);
    expect(onReload).toHaveBeenCalledTimes(1);

    // Tentar novamente volta a montar App sem erro
    nativeInspectionAvailableMock.mockReset();
    nativeInspectionAvailableMock.mockReturnValue(true);
    loadVerifyMock.mockReturnValueOnce(createDeferred<VerifyApi>().promise);
    const retryButton = Array.from(must(alertCard).querySelectorAll('button')).find((b) =>
      b.textContent?.includes('Tentar novamente'),
    ) as HTMLButtonElement;
    click(retryButton);

    expect(container.querySelector('h1')?.textContent).toBe('Verificação de atestações');
    consoleErrorSpy.mockRestore();
  });

  it('usa o primitivo Tabs nas abas de verificação com roving tabIndex e setas pulando a aba desabilitada', async () => {
    nativeInspectionAvailableMock.mockReturnValue(false);
    updaterRuntimeAvailableMock.mockReturnValue(false);
    loadVerifyMock.mockResolvedValue({
      verifyAttestation: async () => ({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      }),
      validateTrustRoot: async () => ({ ok: true, keyCount: 1, fingerprints: ['aa'], error: null }),
      verifyOvbBundle: vi.fn(async () => ({
        ok: true,
        verdictKind: 'verified' as const,
        passedPhases: 0,
        totalPhases: 0,
        passedChecks: 0,
        totalChecks: 0,
        phases: [],
        receipts: [],
        metadata: {
          formatVersion: 2,
          bundleId: '',
          algorithm: '',
          mmrRoot: '',
          computedMmrRoot: '',
          wasmDigest: null,
          policyDigest: null,
          receiptCount: 0,
          archiveBytes: 0,
        },
        error: null,
      })),
      tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
      dispose: vi.fn(),
    });

    const { container } = render(
      <LiveAnnouncerProvider>
        <DesktopApp />
      </LiveAnnouncerProvider>,
    );
    await act(async () => {
      await Promise.resolve();
    });

    const tabAttestation = must(container.querySelector<HTMLButtonElement>('#tab-attestation'));
    const tabModel = must(container.querySelector<HTMLButtonElement>('#tab-model-attestation'));
    const tabOvb = must(container.querySelector<HTMLButtonElement>('#tab-ovb'));

    expect(tabAttestation.getAttribute('aria-controls')).toBe('panel-attestation');
    expect(tabAttestation.tabIndex).toBe(0);
    expect(tabModel.disabled).toBe(true);
    expect(tabModel.tabIndex).toBe(-1);
    expect(tabOvb.tabIndex).toBe(-1);

    // ArrowRight pula #tab-model-attestation (desabilitada) e ativa #tab-ovb
    tabAttestation.focus();
    act(() => {
      tabAttestation.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(tabOvb);
    expect(tabOvb.getAttribute('aria-selected')).toBe('true');
    expect(tabOvb.tabIndex).toBe(0);
    expect(tabAttestation.tabIndex).toBe(-1);
    const panelOvb = container.querySelector<HTMLDivElement>('#panel-ovb');
    expect(panelOvb?.getAttribute('aria-labelledby')).toBe('tab-ovb');

    // ArrowLeft volta para #tab-attestation pulando a aba desabilitada
    act(() => {
      tabOvb.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true, cancelable: true }),
      );
    });
    expect(document.activeElement).toBe(tabAttestation);
    expect(tabAttestation.getAttribute('aria-selected')).toBe('true');
  });

  it('associa #trust-root-manager-json ao alerta de erro via aria-invalid e aria-describedby', async () => {
    nativeInspectionAvailableMock.mockReturnValue(true);
    updaterRuntimeAvailableMock.mockReturnValue(true);
    loadVerifyMock.mockResolvedValue({
      verifyAttestation: async () => ({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      }),
      validateTrustRoot: async (json: string) =>
        json.includes('invalid')
          ? { ok: false, keyCount: 0, fingerprints: [], error: 'JSON inválido' }
          : { ok: true, keyCount: 1, fingerprints: ['aa'], error: null },
      verifyOvbBundle: vi.fn(async () => ({
        ok: true,
        verdictKind: 'verified' as const,
        passedPhases: 0,
        totalPhases: 0,
        passedChecks: 0,
        totalChecks: 0,
        phases: [],
        receipts: [],
        metadata: {
          formatVersion: 2,
          bundleId: '',
          algorithm: '',
          mmrRoot: '',
          computedMmrRoot: '',
          wasmDigest: null,
          policyDigest: null,
          receiptCount: 0,
          archiveBytes: 0,
        },
        error: null,
      })),
      tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
      dispose: vi.fn(),
    });

    const { container } = render(
      <LiveAnnouncerProvider>
        <DesktopApp />
      </LiveAnnouncerProvider>,
    );
    await act(async () => {
      await Promise.resolve();
    });

    click(must(container.querySelector('[data-testid="nav-trust-roots"]')));
    const textarea = must(container.querySelector<HTMLTextAreaElement>('#trust-root-manager-json'));
    const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')?.set;
    act(() => {
      setter?.call(textarea, '{invalid');
      textarea.dispatchEvent(new Event('input', { bubbles: true }));
      textarea.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    const errorEl = container.querySelector<HTMLElement>('#trust-root-manager-json-error');
    expect(errorEl).not.toBeNull();
    expect(errorEl?.getAttribute('role')).toBe('alert');
    expect(textarea.getAttribute('aria-invalid')).toBe('true');
    expect(textarea.getAttribute('aria-describedby')).toBe('trust-root-manager-json-error');
  });

  it('anuncia veredito de atestação vinculada via LiveAnnouncerProvider e transições de fase do UpdateResultCard sem spam de bytes', async () => {
    nativeInspectionAvailableMock.mockReturnValue(true);
    updaterRuntimeAvailableMock.mockReturnValue(true);
    loadVerifyMock.mockResolvedValue({
      verifyAttestation: async () => ({
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      }),
      validateTrustRoot: async () => ({ ok: true, keyCount: 1, fingerprints: ['aa'], error: null }),
      verifyOvbBundle: vi.fn(async () => ({
        ok: true,
        verdictKind: 'verified' as const,
        passedPhases: 0,
        totalPhases: 0,
        passedChecks: 0,
        totalChecks: 0,
        phases: [],
        receipts: [],
        metadata: {
          formatVersion: 2,
          bundleId: '',
          algorithm: '',
          mmrRoot: '',
          computedMmrRoot: '',
          wasmDigest: null,
          policyDigest: null,
          receiptCount: 0,
          archiveBytes: 0,
        },
        error: null,
      })),
      tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
      dispose: vi.fn(),
    });

    const inspectionResult: InspectionResult = {
      kind: 'inspected',
      inspection: {
        path: '/modelos/arkhe.gguf',
        bytes: 1024,
        digest_hex: 'a'.repeat(64),
        header: {
          ok: true,
          magic_ok: true,
          available_bytes: 1024,
          version: 3,
          tensor_count: 10,
          metadata_kv_count: 4,
          error: null,
        },
      },
    };
    inspectGgufModelMock.mockResolvedValueOnce(inspectionResult);
    verifyModelAttestationMock.mockResolvedValueOnce({
      kind: 'verified',
      report: {
        ok: true,
        header: inspectionResult.inspection.header,
        model_digest_hex: 'a'.repeat(64),
        declared_payload_digest_hex: 'a'.repeat(64),
        link: {
          ok: true,
          expected_hex: 'a'.repeat(64),
          computed_hex: 'a'.repeat(64),
          error: null,
        },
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
    });

    const updateInfo: UpdateInfo = {
      version: '2.0.0',
      currentVersion: '1.0.0',
      notes: 'Notas de lançamento',
      publishedAt: '2026-12-12T00:00:00Z',
      assetName: 'arkhe-2.0.0.AppImage',
      assetKind: 'appimage',
      updateAvailable: true,
    };
    checkForUpdateMock.mockResolvedValueOnce({ kind: 'available', update: updateInfo });

    let emitProgress: ((progress: UpdateDownloadProgress) => void) | undefined;
    const installDeferred = createDeferred<UpdateInstallResult>();
    installUpdateMock.mockImplementationOnce((_info, onProgress) => {
      emitProgress = onProgress;
      return installDeferred.promise;
    });

    const { container } = render(
      <LiveAnnouncerProvider>
        <DesktopApp />
      </LiveAnnouncerProvider>,
    );
    await act(async () => {
      await Promise.resolve();
    });

    // Preenche atestação compartilhada para habilitar a verificação vinculada no fluxo GGUF
    const attestationInput = must(container.querySelector<HTMLTextAreaElement>('#attestation'));
    const textareaSetter = Object.getOwnPropertyDescriptor(
      HTMLTextAreaElement.prototype,
      'value',
    )?.set;
    act(() => {
      textareaSetter?.call(attestationInput, '{"ok":true}');
      attestationInput.dispatchEvent(new Event('input', { bubbles: true }));
      attestationInput.dispatchEvent(new Event('change', { bubbles: true }));
    });

    // 1) Verifica anúncio de atestação vinculada no fluxo GGUF sem mover foco
    click(must(container.querySelector('[data-testid="nav-gguf"]')));
    const modelInput = must(container.querySelector<HTMLInputElement>('#model-path'));
    const inputSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
    act(() => {
      inputSetter?.call(modelInput, '/modelos/arkhe.gguf');
      modelInput.dispatchEvent(new Event('input', { bubbles: true }));
      modelInput.dispatchEvent(new Event('change', { bubbles: true }));
    });
    const ggufForm = must(container.querySelector<HTMLFormElement>('main form'));
    act(() => {
      ggufForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    const verifyLinkedBtn = Array.from(container.querySelectorAll('main button')).find((b) =>
      b.textContent?.includes('Verificar atestação'),
    ) as HTMLButtonElement;
    expect(verifyLinkedBtn).toBeDefined();
    verifyLinkedBtn.focus();
    click(verifyLinkedBtn);
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    expect(document.activeElement).toBe(verifyLinkedBtn);
    const polite = container.querySelector('[data-slot="live-announcer-polite"]');
    expect(polite?.textContent).toContain('Verificada');

    // 2) Verifica UpdateResultCard anunciando apenas transições de fase (started -> downloading -> finished)
    click(must(container.querySelector('[data-testid="nav-updates"]')));
    const checkBtn = Array.from(container.querySelectorAll('main button')).find((b) =>
      b.textContent?.includes('Procurar atualizações'),
    ) as HTMLButtonElement;
    click(checkBtn);
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });

    const installBtn = Array.from(container.querySelectorAll('main button')).find((b) =>
      b.textContent?.includes('Baixar e instalar'),
    ) as HTMLButtonElement;
    click(installBtn);
    const confirmBtn = Array.from(container.querySelectorAll('main button')).find((b) =>
      b.textContent?.includes('Confirmar instalação'),
    ) as HTMLButtonElement;
    click(confirmBtn);

    const phaseStatus = container.querySelector<HTMLElement>(
      '.app-update__progress-label[role="status"][aria-live="polite"]',
    );
    const byteStats = container.querySelector<HTMLElement>('.app-update__progress-stats');
    expect(phaseStatus).not.toBeNull();
    expect(byteStats?.closest('[role="status"], [aria-live]')).toBeNull();
    expect(phaseStatus?.textContent).toContain('Iniciando download');

    // Múltiplos ticks de bytes na fase downloading não alteram o texto da região live
    act(() => {
      emitProgress?.({ phase: 'downloading', downloaded: 512, total: 2048 });
    });
    const downloadingLabel = phaseStatus?.textContent;
    expect(downloadingLabel).toContain('Baixando atualização');
    expect(byteStats?.textContent).toContain('512');

    act(() => {
      emitProgress?.({ phase: 'downloading', downloaded: 1024, total: 2048 });
    });
    expect(phaseStatus?.textContent).toBe(downloadingLabel);
    expect(byteStats?.textContent).toContain('1,0');

    act(() => {
      emitProgress?.({ phase: 'finished', downloaded: 2048, total: 2048 });
    });
    expect(phaseStatus?.textContent).toContain('Concluindo instalação');

    await act(async () => {
      installDeferred.resolve({ kind: 'installed', update: updateInfo });
      await installDeferred.promise;
    });
  });
});
